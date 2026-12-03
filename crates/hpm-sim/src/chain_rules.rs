//! Ethereum Mainnet, OP Stack, and Arbitrum One chain rules, hardfork resolution, and fee
//! accounting (`FC-08`, `SPEC-03 §2.2`).

use std::sync::Arc;

use alloy_consensus::{Header, SignableTransaction, TxEip1559};
use alloy_eips::eip2718::Encodable2718;
use alloy_eips::eip2930::AccessList;
use alloy_eips::eip7825::MAX_TX_GAS_LIMIT_OSAKA;
use alloy_eips::eip7840::BlobParams;
use alloy_evm::eth::spec::EthSpec;
use alloy_evm::{EvmEnv, spec_by_timestamp_and_block_number};
use alloy_hardforks::{EthereumHardforks, ForkCondition};
use alloy_primitives::{
    Address, B256, Bytes as AlloyBytes, Signature, TxKind, U256, address, b256,
};
use base_common_chains::{BaseUpgradeExt, ChainConfig, ChainUpgrades, Upgrades};
use base_common_evm::{BaseEvmFactory, BaseSpecId, BaseTransaction, BaseUpgrade, L1BlockInfo};
use hpm_domain::Chain;
use hpm_rpc::{RollupDaModel, SnapshotHeader};
use revm::context::{BlockEnv, CfgEnv, TxEnv};
use revm::context_interface::block::BlobExcessGasAndPrice;
use revm::primitives::hardfork::SpecId;

use crate::error::SimError;

/// Ethereum Mainnet Osaka activation timestamp (`2025-12-03T21:49:11Z`).
pub const MAINNET_OSAKA_TIMESTAMP: u64 = 1_764_798_551;
/// Ethereum Mainnet BPO1 activation timestamp (`2025-12-09T14:21:11Z`).
pub const MAINNET_BPO1_TIMESTAMP: u64 = 1_765_290_071;
/// Ethereum Mainnet BPO2 activation timestamp (`2026-01-07T01:01:11Z`).
pub const MAINNET_BPO2_TIMESTAMP: u64 = 1_767_747_671;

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

/// Jovian operator fee multiplier (`gas_used * operatorFeeScalar * 100 + operatorFeeConstant`).
const JOVIAN_OPERATOR_FEE_MULTIPLIER: u128 = 100;

/// Minimum supported Ethereum Mainnet timestamp (Cancun `2024-03-13T13:55:35Z`).
const MIN_MAINNET_TIMESTAMP: u64 = 1_710_338_135;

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

/// Optional explicit L1 DA & operator fee parameters for Base offline witnesses.
///
/// Over live/forked Base state (`LoadFromPredeploy`), `BaseEvm` automatically reloads [`L1BlockInfo`]
/// from the `L1Block` predeploy (`0x4200000000000000000000000000000000000015`). Over offline witness
/// DBs lacking `L1Block` predeploy storage, supply [`BaseL1FeeConfig::Explicit`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Base L1 fee source ontology"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BaseL1FeeConfig {
    /// Reload L1 block parameters directly from the `L1Block` predeploy storage slots in the DB.
    LoadFromPredeploy,
    /// Use explicit L1 DA & Jovian operator fee parameters (pinned to `l2_block = block_number`).
    Explicit(Arc<L1BlockInfo>),
}

impl BaseL1FeeConfig {
    /// Wraps an explicit [`L1BlockInfo`] into [`Self::Explicit`].
    #[must_use]
    pub fn explicit(info: L1BlockInfo) -> Self {
        Self::Explicit(Arc::new(info))
    }

    /// Builds a realistic Base post-Jovian explicit [`L1BlockInfo`] for deterministic offline
    /// simulation tests and benchmarks.
    #[must_use]
    pub fn realistic_offline_post_jovian(block_number: u64) -> Self {
        Self::Explicit(Arc::new(L1BlockInfo {
            l2_block: Some(U256::from(block_number)),
            l1_base_fee: U256::from(2_000_000_000u64),
            l1_fee_overhead: None,
            l1_base_fee_scalar: U256::from(2_269u64),
            l1_blob_base_fee: Some(U256::from(1_000_000u64)),
            l1_blob_base_fee_scalar: Some(U256::from(1_055_762u64)),
            operator_fee_scalar: Some(U256::from(2u64)),
            operator_fee_constant: Some(U256::from(1_000u64)),
            da_footprint_gas_scalar: Some(400u16),
            empty_ecotone_scalars: false,
            tx_l1_cost: None,
        }))
    }
}

/// Ethereum Mainnet execution context (`EthEvmFactory`, `SpecId::OSAKA`/`PRAGUE`, explicit
/// timestamp-derived `BlobParams`).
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
    /// Resolved REVM [`SpecId`].
    pub spec_id: SpecId,
    /// Timestamp-derived EIP-7840 / BPO blob parameters.
    pub blob_params: BlobParams,
}

impl MainnetSimContext {
    /// Constructs a validated [`MainnetSimContext`] from `header` and `mode`.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::UnsupportedFork`] if `header.chain != Chain::EthereumMainnet` or if the
    /// resolved block timestamp precedes the supported EIP-4844 Cancun hardfork ladder.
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
        if timestamp < MIN_MAINNET_TIMESTAMP {
            return Err(SimError::UnsupportedFork {
                chain: Chain::EthereumMainnet,
                timestamp,
            });
        }

        let eth_spec = EthSpec::mainnet();
        let spec_id = spec_by_timestamp_and_block_number(&eth_spec, timestamp, block_number);
        let blob_params = mainnet_blob_params_at(&eth_spec, timestamp);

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
        })
    }

    /// Sets the explicit block `PREVRANDAO` (`mix_hash`) value (`FC-08`).
    #[must_use]
    pub const fn with_prevrandao(mut self, prevrandao: B256) -> Self {
        self.prevrandao = prevrandao;
        self
    }

    /// Builds an [`EvmEnv`] for `EthEvmFactory` with explicit BPO-aware `BlobParams` (`SPEC-03 §2.2`).
    #[must_use]
    pub fn build_evm_env(&self) -> EvmEnv {
        let consensus_header = Header {
            number: self.block_number,
            timestamp: self.timestamp,
            beneficiary: self.beneficiary,
            gas_limit: self.block_gas_limit,
            base_fee_per_gas: Some(self.base_fee),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(self.header.excess_blob_gas.unwrap_or(0)),
            mix_hash: self.prevrandao,
            ..Header::default()
        };
        let mut env = EvmEnv::for_eth_block(
            consensus_header,
            EthSpec::mainnet(),
            self.header.chain.chain_id().0,
            Some(self.blob_params),
        );
        if self.header.chain == Chain::ArbitrumOne {
            env.cfg_env =
                CfgEnv::new_with_spec(self.spec_id).with_chain_id(self.header.chain.chain_id().0);
            env.cfg_env.tx_gas_limit_cap = Some(self.block_gas_limit);
        }
        env
    }
}

/// Shared OP Stack execution context for Base and Optimism, including L1 DA, operator
/// fees and fee vaults.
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
    /// Resolved Base hardfork [`BaseSpecId`].
    pub spec_id: BaseSpecId,
    /// L1 data availability & operator fee source.
    pub l1_fee_config: BaseL1FeeConfig,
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
        let spec_id = match header.chain {
            Chain::Base => resolve_base_spec(ChainUpgrades::mainnet(), timestamp)?,
            Chain::Optimism => optimism_spec(timestamp)?,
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
            spec_id,
            l1_fee_config,
        })
    }

    /// Sets the explicit block `PREVRANDAO` value (`FC-08`).
    #[must_use]
    pub const fn with_prevrandao(mut self, prevrandao: B256) -> Self {
        self.prevrandao = prevrandao;
        self
    }

    /// Builds an [`EvmEnv<BaseSpecId>`] mirroring `BaseEvmEnvBuilder` without linking `reth`.
    #[must_use]
    pub fn build_evm_env(&self) -> EvmEnv<BaseSpecId> {
        let mut cfg =
            CfgEnv::new_with_spec(self.spec_id).with_chain_id(self.header.chain.chain_id().0);
        if self.spec_id.is_enabled_in(BaseUpgrade::Azul) {
            cfg.tx_gas_limit_cap = Some(MAX_TX_GAS_LIMIT_OSAKA);
        }
        let block = BlockEnv {
            number: U256::from(self.block_number),
            beneficiary: self.beneficiary,
            timestamp: U256::from(self.timestamp),
            gas_limit: self.block_gas_limit,
            basefee: self.base_fee,
            difficulty: U256::ZERO,
            prevrandao: Some(self.prevrandao),
            blob_excess_gas_and_price: Some(BlobExcessGasAndPrice {
                excess_blob_gas: 0,
                blob_gasprice: 1,
            }),
            slot_num: 0,
        };
        EvmEnv::new(cfg, block)
    }

    /// Computes the OP Stack L1 data fee and operator fee under the active upgrade
    /// given the active [`L1BlockInfo`] and gas consumed.
    #[must_use]
    pub fn compute_l1_and_operator_fees(
        &self,
        l1_info: &L1BlockInfo,
        enveloped_tx: &[u8],
        tx_gas_used: u64,
    ) -> (U256, U256) {
        let mut info_copy = l1_info.clone();
        let l1_fee = info_copy.calculate_tx_l1_cost(enveloped_tx, self.spec_id);
        let operator_fee = compute_base_operator_fee(l1_info, tx_gas_used, self.spec_id);
        (l1_fee, operator_fee)
    }
}

// OP Mainnet activation times from the Superchain Registry's mainnet/op.toml.
const fn optimism_spec(timestamp: u64) -> Result<BaseSpecId, SimError> {
    let upgrade = match timestamp {
        1_783_526_401.. => BaseUpgrade::Azul, // Karst's Osaka execution and Jovian fee rules.
        1_764_691_201.. => BaseUpgrade::Jovian,
        1_746_806_401.. => BaseUpgrade::Isthmus,
        1_736_445_601.. => BaseUpgrade::Holocene,
        1_726_070_401.. => BaseUpgrade::Granite,
        1_720_627_201.. => BaseUpgrade::Fjord,
        1_710_374_401.. => BaseUpgrade::Ecotone,
        1_704_992_401.. => BaseUpgrade::Canyon,
        1_686_068_903.. => BaseUpgrade::Regolith,
        _ => {
            return Err(SimError::UnsupportedFork {
                chain: Chain::Optimism,
                timestamp,
            });
        }
    };
    Ok(BaseSpecId::new(upgrade))
}

/// Arbitrum One execution context with pinned Nitro posting prices.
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
            SpecId::OSAKA
        } else if timestamp >= 1_750_200_983 {
            SpecId::PRAGUE
        } else {
            SpecId::CANCUN
        };
        Self {
            l2: MainnetSimContext {
                header,
                block_number,
                timestamp,
                base_fee,
                beneficiary,
                prevrandao: B256::ZERO,
                block_gas_limit: 32_000_000,
                spec_id,
                blob_params: BlobParams::cancun(),
            },
            da_model: None,
        }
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

/// Closed enum dispatching chain-specific local REVM rules without trait objects (`FC-08`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed supported chain-rule execution ontology per SPEC-03 §2.1"
)]
#[derive(Clone, Debug)]
pub enum ChainSimulator {
    /// Ethereum Mainnet (`chain_id = 1`, `EthEvmFactory`, Osaka/BPO2).
    EthereumMainnet(MainnetSimContext),
    /// Base Mainnet (`chain_id = 8453`, `BaseEvmFactory`, Jovian to Denim + L1/operator fees).
    BaseMainnet(BaseSimContext),
    /// Optimism Mainnet using the shared OP Stack execution and fee engine.
    Optimism(BaseSimContext),
    /// Arbitrum One using the Nitro posting model alongside L2 EVM execution.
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
}

/// Returns `true` iff `hpm-sim` simulates and certifies blocks executed under `upgrade`
/// (`FC-08`; design §5.9 SIM-01).
///
/// A closed allowlist ending at [`BaseUpgrade::Denim`], the newest upgrade the pinned base commit
/// schedules on mainnet. Everest, Zenith and any upgrade a later base commit adds fail closed
/// until the pin moves and this list is extended on purpose: an upgrade the simulator does not
/// know must never be simulated under the rules of the one before it.
#[must_use]
pub const fn is_supported_base_upgrade(upgrade: BaseUpgrade) -> bool {
    matches!(
        upgrade,
        BaseUpgrade::Fjord
            | BaseUpgrade::Granite
            | BaseUpgrade::Holocene
            | BaseUpgrade::Isthmus
            | BaseUpgrade::Jovian
            | BaseUpgrade::Azul
            | BaseUpgrade::Beryl
            | BaseUpgrade::Cobalt
            | BaseUpgrade::Denim
    )
}

/// Resolves the Base upgrade active at `timestamp` under the `upgrades` schedule, failing closed
/// above the supported ceiling ([`is_supported_base_upgrade`]).
///
/// [`BaseSimContext::from_header`] calls this with the pinned mainnet schedule
/// ([`ChainUpgrades::mainnet`]); other schedules exist for tests and replay tooling.
///
/// # Errors
///
/// Returns [`SimError::UnsupportedFork`] when the upgrade active at `timestamp` is outside the
/// supported list (an upgrade before Fjord, or one after Denim).
pub fn resolve_base_spec(upgrades: impl Upgrades, timestamp: u64) -> Result<BaseSpecId, SimError> {
    let spec_id = BaseSpecId::from_timestamp(upgrades, timestamp);
    if is_supported_base_upgrade(spec_id.upgrade()) {
        Ok(spec_id)
    } else {
        Err(SimError::UnsupportedFork {
            chain: Chain::Base,
            timestamp,
        })
    }
}

// ------------------------------------------------------------------ schedule evidence (SIM-01)
//
// The allowlist above refuses only an upgrade the *pinned* schedule names. An upgrade Base
// activates before the pin learns its timestamp (Everest while `MAINNET.everest_timestamp` is
// still `None` at `990694f`) would resolve to Denim forever. Base's authoritative schedule is
// Ethereum's `ProtocolVersions` contract ([`BASE_PROTOCOL_VERSIONS_L1`]): its `getSchedule()`
// lists one activation per registered upgrade in [`BaseUpgrade::CONTRACT_VARIANTS`] order, and
// Base's proofs commit the schedule id derived from it. So the rule below admits a Base
// certificate only with evidence of that schedule, read at a known L1 block, and only for a
// window that ends before the horizon the evidence supports ([`base_certification_horizon`]).
// Simulation never needs evidence; only certification does (design §5.9, "Upgrades the pin does
// not know"). Nothing calls the rule in schema 1.x: owner decision O5 (2026-11-30) keeps it unenforced
// there until DS-6, because a compiled attestation would lapse; task 26.2 enforces it for v2 with
// a live L1 read.

/// Ethereum Mainnet `ProtocolVersions` proxy holding Base mainnet's upgrade schedule.
///
/// It answers `getSchedule() -> uint64[]` and `minimumProtocolVersion() -> uint256`. Documentary
/// in this crate: nothing here reads it; the attestation constants below record one read of it.
pub const BASE_PROTOCOL_VERSIONS_L1: Address =
    address!("0x7480Afc8D99a5c645c247dB5A1e4a4f440e6e095");

/// The assumed minimum notice, in seconds, between an activation's entry in
/// [`BASE_PROTOCOL_VERSIONS_L1`] and the activation itself (72 hours).
///
/// It must exceed the longest window certified after one read (the finalized-head lag plus a
/// 24-hour approval window) and stay well below the shortest notice Base has given (Beryl: 7
/// days from the mainnet scheduling commit to activation).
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
/// Recorded for review only; it is never a refusal, because the pinned base commit is not a
/// release.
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
    /// Builds evidence from one `getSchedule()` read at the L1 block `l1_block_number`
    /// (`l1_block_hash`, timestamp `l1_timestamp`).
    ///
    /// Not public: evidence decides how far certification reaches, so outside this crate only
    /// [`Self::attested`] exists until task 26.2 fills evidence from `hpm-rpc`'s pinned finalized
    /// L1 read. The tests here build synthetic reads with it.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::ScheduleUnverified`] (with no horizon) when the read carries more
    /// than [`BASE_SCHEDULE_MAX_ENTRIES`] entries, or names L1 block `0`, the zero hash or a zero
    /// L1 timestamp, none of which a finalized Ethereum read can have.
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

    /// The `getSchedule()` entries, in [`BaseUpgrade::CONTRACT_VARIANTS`] order (`0`: not
    /// scheduled).
    #[must_use]
    pub fn entries(&self) -> &[u64] {
        &self.entries
    }
}

/// The pinned base commit's mainnet activation of each [`BaseUpgrade::CONTRACT_VARIANTS`]
/// entry, in that order (`None`: unscheduled): [`contract_schedule`] of
/// [`ChainConfig::mainnet`].
#[must_use]
pub fn pinned_contract_schedule() -> Vec<Option<u64>> {
    contract_schedule(ChainConfig::mainnet())
}

/// `config`'s activation of each [`BaseUpgrade::CONTRACT_VARIANTS`] entry, in that order
/// (`None`: unscheduled).
///
/// Taken from the chain config rather than [`ChainUpgrades`], because Delta and the Pectra blob
/// schedule are contract-backed but have no place on the execution ladder. A legacy `Some(0)`
/// (active from genesis) cannot be written on L1, where `0` means unscheduled, so it diverges
/// from every evidence at time `0` and nothing certifies.
#[must_use]
pub fn contract_schedule(config: &ChainConfig) -> Vec<Option<u64>> {
    let upgrades = config.upgrade_config();
    BaseUpgrade::CONTRACT_VARIANTS
        .iter()
        .map(|upgrade| upgrades.activation_timestamp(*upgrade))
        .collect()
}

/// `config`'s execution ladder, as [`ChainUpgrades::mainnet`] builds it for mainnet.
fn execution_ladder(config: &ChainConfig) -> ChainUpgrades {
    ChainUpgrades::new(BaseUpgrade::forks_for(config))
}

/// The first L2 time at which the pin's set of active upgrades and the set `entries` (a
/// `getSchedule()` read) describe differ, or `None` when they never differ.
///
/// Entry `i` is compared with `pin[i]`; a missing or `0` entry means unscheduled, as does a pin
/// position past the ladder. This covers an upgrade the binary does not know (`i >=
/// pin.len()`), an activation recorded only on L1, and a rescheduled or cancelled known upgrade.
#[must_use]
pub fn first_schedule_divergence(pin: &[Option<u64>], entries: &[u64]) -> Option<u64> {
    let positions = pin.len().max(entries.len());
    (0..positions)
        .filter_map(|position| {
            let pinned = pin.get(position).copied().flatten();
            let read = entries.get(position).copied().filter(|entry| *entry > 0);
            if pinned == read {
                None
            } else {
                pinned.into_iter().chain(read).min()
            }
        })
        .min()
}

/// The earliest activation `upgrades` schedules for an upgrade above the supported ceiling
/// (after [`BaseUpgrade::Denim`]), or `None`.
///
/// A block- or difficulty-activated condition there cannot be placed in time, so it counts as
/// active from `0`.
#[must_use]
pub fn first_activation_above_ceiling(upgrades: impl Upgrades) -> Option<u64> {
    BaseUpgrade::VARIANTS
        .iter()
        .filter(|upgrade| **upgrade > BaseUpgrade::Denim)
        .filter_map(|upgrade| match upgrades.fork_condition(*upgrade) {
            ForkCondition::Never => None,
            ForkCondition::Timestamp(at) => Some(at),
            ForkCondition::Block(_) | ForkCondition::TTD { .. } => Some(0),
        })
        .min()
}

/// The certification horizon `H = min(D, A, τ + N)` of `evidence` against the schedule of
/// `config` (the pin: [`ChainConfig::mainnet`]).
///
/// `D` is the first divergence of `evidence` from `config`'s [`contract_schedule`]
/// ([`first_schedule_divergence`]), `A` the first activation `config`'s execution ladder
/// schedules above the ceiling ([`first_activation_above_ceiling`]), and `τ + N` the L1 time of
/// the read plus [`BASE_SCHEDULE_NOTICE_FLOOR_SECS`] (saturating). Both schedules come from the
/// one `config`, so the pin compared with the evidence is the pin that resolves the upgrade.
///
/// Every L2 time before `H` runs under the rules the pin resolves, provided no activation is
/// entered on L1 after it happens (exact up to `τ`) and none gets less than the notice floor
/// (`τ` to `τ + N`).
#[must_use]
pub fn base_certification_horizon(config: &ChainConfig, evidence: &BaseScheduleEvidence) -> u64 {
    horizon_of(
        execution_ladder(config),
        &contract_schedule(config),
        evidence,
    )
}

/// [`base_certification_horizon`] over an execution ladder and a contract schedule given apart
/// (the tests use ladders a [`ChainConfig`] cannot express, such as Zenith).
fn horizon_of(
    upgrades: impl Upgrades,
    pin: &[Option<u64>],
    evidence: &BaseScheduleEvidence,
) -> u64 {
    let evidence_age_cap = evidence
        .l1_timestamp
        .saturating_add(BASE_SCHEDULE_NOTICE_FLOOR_SECS);
    first_schedule_divergence(pin, &evidence.entries)
        .into_iter()
        .chain(first_activation_above_ceiling(upgrades))
        .fold(evidence_age_cap, u64::min)
}

/// Resolves the Base upgrade under `config` (the pin: [`ChainConfig::mainnet`]) for a step
/// executing at `start` whose approval runs to `end`, and admits it for certification only when
/// `evidence` covers the window.
///
/// The step must pass the allowlist at `start` ([`resolve_base_spec`]), evidence must be present,
/// and `max(start, end)` must be before [`base_certification_horizon`]. Callers that never
/// certify (dry runs, previews, replays of mined blocks) call [`resolve_base_spec`] instead.
///
/// # Errors
///
/// Returns [`SimError::UnsupportedFork`] when the allowlist refuses `start`, and
/// [`SimError::ScheduleUnverified`] when `evidence` is `None` or the window reaches the horizon.
pub fn certify_base_window(
    config: &ChainConfig,
    evidence: Option<&BaseScheduleEvidence>,
    start: u64,
    end: u64,
) -> Result<BaseSpecId, SimError> {
    certify_window(
        execution_ladder(config),
        &contract_schedule(config),
        evidence,
        start,
        end,
    )
}

/// [`certify_base_window`] over an execution ladder and a contract schedule given apart.
fn certify_window(
    upgrades: impl Upgrades,
    pin: &[Option<u64>],
    evidence: Option<&BaseScheduleEvidence>,
    start: u64,
    end: u64,
) -> Result<BaseSpecId, SimError> {
    let spec_id = resolve_base_spec(&upgrades, start)?;
    let unverified = |horizon| SimError::ScheduleUnverified {
        chain: Chain::Base,
        start,
        end,
        horizon,
    };
    let evidence = evidence.ok_or_else(|| unverified(None))?;
    let horizon = horizon_of(&upgrades, pin, evidence);
    if start.max(end) < horizon {
        Ok(spec_id)
    } else {
        Err(unverified(Some(horizon)))
    }
}

/// Returns the [`BaseEvmFactory`] for Base simulations: `BaseEvmFactory::new(None)`, which wires
/// no static activation admin.
///
/// This departs from Base's own node on purpose. The node passes the chain config's Beryl
/// activation admin (`ChainConfig::beryl_activation_admin_address`) as a static fallback, which
/// the activation registry's `admin()` returns while its state-backed admin slot is zero, as it is
/// on mainnet. Without the fallback, `admin()` reads the zero address here, and a call that only
/// that admin may make reverts. `hpm` never acts as Base's activation admin, and the feature flags
/// come from chain state either way, so no step `hpm` plans depends on the difference.
///
/// `pipeline.rs` still builds its Base EVMs with `BaseEvmFactory::default()`, which equals this
/// at the pinned base commit (a unit test holds the two equal); those call sites move here with
/// the pipeline's next behavioural change.
#[must_use]
pub const fn base_evm_factory() -> BaseEvmFactory {
    BaseEvmFactory::new(None)
}

/// Derives exact Ethereum Mainnet EIP-7840 / BPO [`BlobParams`] for `timestamp`.
#[must_use]
pub fn mainnet_blob_params_at(eth_spec: &EthSpec, timestamp: u64) -> BlobParams {
    if eth_spec.is_bpo2_active_at_timestamp(timestamp) {
        BlobParams::bpo2()
    } else if eth_spec.is_bpo1_active_at_timestamp(timestamp) {
        BlobParams::bpo1()
    } else if eth_spec.is_prague_active_at_timestamp(timestamp) {
        BlobParams::prague()
    } else {
        BlobParams::cancun()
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
    pub input: AlloyBytes,
}

/// Encodes a deterministic EIP-2718 EIP-1559 envelope for rollup L1 DA fee estimation.
///
/// Uses a fixed 65-byte placeholder ECDSA signature for unsigned simulation. A real signature
/// can change the exact compressed size when the transaction is posted.
#[must_use]
pub fn encode_placeholder_eip1559_envelope(params: EnvelopeFeeInput) -> AlloyBytes {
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
    let r = b256!("0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    let s = b256!("0x2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40");
    let sig = Signature::new(U256::from_be_bytes(r.0), U256::from_be_bytes(s.0), false);
    AlloyBytes::from(tx.into_signed(sig).encoded_2718())
}

/// Builds a [`BaseTransaction<TxEnv>`] carrying an accurate EIP-2718 envelope for Base Fjord L1
/// data fee calculation.
///
/// # Errors
///
/// Returns [`SimError::InvalidTxEnv`] if REVM rejects any transaction envelope field.
pub fn build_base_transaction(
    tx_env: TxEnv,
    enveloped_tx: AlloyBytes,
) -> Result<BaseTransaction<TxEnv>, SimError> {
    let mut base_tx = BaseTransaction::new(tx_env);
    base_tx.enveloped_tx = Some(enveloped_tx);
    Ok(base_tx)
}

/// Computes the exact Base operator fee for `tx_gas_used` under `spec`.
///
/// - Jovian and later: `tx_gas_used * operator_fee_scalar * 100 + operator_fee_constant`
/// - Isthmus: `(tx_gas_used * operator_fee_scalar) / 1_000_000 + operator_fee_constant`
/// - Pre-Isthmus: `0`
#[must_use]
pub fn compute_base_operator_fee(
    l1_info: &L1BlockInfo,
    tx_gas_used: u64,
    spec: BaseSpecId,
) -> U256 {
    if !spec.is_enabled_in(BaseUpgrade::Isthmus) {
        return U256::ZERO;
    }
    let scalar = l1_info.operator_fee_scalar.unwrap_or(U256::ZERO);
    let constant = l1_info.operator_fee_constant.unwrap_or(U256::ZERO);
    if scalar.is_zero() && constant.is_zero() {
        return U256::ZERO;
    }
    let gas = U256::from(tx_gas_used);
    if spec.is_enabled_in(BaseUpgrade::Jovian) {
        gas.saturating_mul(scalar)
            .saturating_mul(U256::from(JOVIAN_OPERATOR_FEE_MULTIPLIER))
            .saturating_add(constant)
    } else {
        gas.saturating_mul(scalar)
            .checked_div(U256::from(L1BlockInfo::OPERATOR_FEE_SCALAR_DECIMAL))
            .unwrap_or(U256::ZERO)
            .saturating_add(constant)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use alloy_hardforks::EthereumHardfork;
    use hpm_domain::DiagCode;
    use proptest::collection::vec;
    use proptest::option;
    use proptest::prelude::{Strategy, prop_assert, prop_assert_eq, prop_oneof, proptest};

    use super::*;

    const BASE_MAINNET_CHAIN_ID: u64 = 8453;

    /// Base Mainnet Fjord activation (`2024-07-10T16:00:01Z`), the oldest supported upgrade.
    const BASE_FJORD_TIMESTAMP: u64 = 1_720_627_201;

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
        let envelope = encode_placeholder_eip1559_envelope(EnvelopeFeeInput {
            chain_id: header.chain.chain_id().0,
            nonce: 4,
            gas_limit: 200_000,
            max_fee_per_gas: 10_000_000,
            max_priority_fee_per_gas: 1_000_000,
            to: Address::repeat_byte(0x20),
            value: U256::from(1_000),
            input: AlloyBytes::from_static(&[0; 1024]),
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

    /// The exact supported ladder, oldest first.
    const SUPPORTED: [BaseUpgrade; 9] = [
        BaseUpgrade::Fjord,
        BaseUpgrade::Granite,
        BaseUpgrade::Holocene,
        BaseUpgrade::Isthmus,
        BaseUpgrade::Jovian,
        BaseUpgrade::Azul,
        BaseUpgrade::Beryl,
        BaseUpgrade::Cobalt,
        BaseUpgrade::Denim,
    ];

    #[test]
    fn supported_upgrades_are_a_closed_list_ending_at_denim() {
        let supported: Vec<BaseUpgrade> = BaseUpgrade::VARIANTS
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
        let schedule = ChainUpgrades::mainnet();
        for (upgrade, timestamp) in [
            (BaseUpgrade::Fjord, BASE_FJORD_TIMESTAMP),
            (BaseUpgrade::Jovian, BASE_JOVIAN_TIMESTAMP),
            (BaseUpgrade::Azul, BASE_AZUL_TIMESTAMP),
            (BaseUpgrade::Beryl, BASE_BERYL_TIMESTAMP),
            (BaseUpgrade::Cobalt, BASE_COBALT_TIMESTAMP),
            (BaseUpgrade::Denim, BASE_DENIM_TIMESTAMP),
        ] {
            assert_eq!(
                schedule.fork_condition(upgrade),
                ForkCondition::Timestamp(timestamp),
                "{upgrade:?} timestamp drifted from the pinned base commit"
            );
        }
        // A re-pin that schedules Everest must also extend the allowlist on purpose.
        assert_eq!(
            schedule.fork_condition(BaseUpgrade::Everest),
            ForkCondition::Never,
            "the pinned base commit schedules nothing after Denim"
        );
    }

    #[test]
    fn denim_activates_exactly_at_its_timestamp() {
        let before = resolve_base_spec(ChainUpgrades::mainnet(), BASE_DENIM_TIMESTAMP - 1);
        let at = resolve_base_spec(ChainUpgrades::mainnet(), BASE_DENIM_TIMESTAMP);
        assert_eq!(
            before.map(BaseSpecId::upgrade).ok(),
            Some(BaseUpgrade::Cobalt)
        );
        assert_eq!(at.map(BaseSpecId::upgrade).ok(), Some(BaseUpgrade::Denim));
    }

    #[test]
    fn evm_factory_leaves_out_the_nodes_static_activation_admin() {
        assert_eq!(base_evm_factory().activation_admin_address(), None);
        assert_eq!(
            base_evm_factory().activation_admin_address(),
            BaseEvmFactory::default().activation_admin_address(),
            "the pipeline's `BaseEvmFactory::default()` must stay equal to `new(None)`"
        );
        assert!(
            ChainConfig::beryl_activation_admin_address_by_chain_id(BASE_MAINNET_CHAIN_ID)
                .is_some(),
            "Base's node wires a static mainnet activation admin that `base_evm_factory` leaves \
             out on purpose; if the pinned commit drops it, update that function's documentation"
        );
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
    fn ladder(fjord_to_denim: [u64; 9], everest: Option<u64>) -> ChainUpgrades {
        let mut forks: Vec<(BaseUpgrade, ForkCondition)> = SUPPORTED
            .iter()
            .copied()
            .zip(fjord_to_denim.map(ForkCondition::Timestamp))
            .collect();
        forks.extend(everest.map(|at| (BaseUpgrade::Everest, ForkCondition::Timestamp(at))));
        ChainUpgrades::new(forks)
    }

    /// The contract schedule a ladder implies (Delta and the Pectra blob schedule unscheduled).
    fn contract_schedule_of(upgrades: &ChainUpgrades) -> Vec<Option<u64>> {
        BaseUpgrade::CONTRACT_VARIANTS
            .iter()
            .map(|upgrade| match upgrades.fork_condition(*upgrade) {
                ForkCondition::Timestamp(at) => Some(at),
                _ => None,
            })
            .collect()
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

    /// Base mainnet with Zenith (off the execution ladder) activated at `.1`.
    struct MainnetWithZenith(ChainUpgrades, u64);

    impl EthereumHardforks for MainnetWithZenith {
        fn ethereum_fork_activation(&self, fork: EthereumHardfork) -> ForkCondition {
            self.0.ethereum_fork_activation(fork)
        }
    }

    impl Upgrades for MainnetWithZenith {
        fn fork_condition(&self, fork: BaseUpgrade) -> ForkCondition {
            if fork == BaseUpgrade::Zenith {
                ForkCondition::Timestamp(self.1)
            } else {
                self.0.fork_condition(fork)
            }
        }
    }

    /// How [`certify_base_window`] answered.
    #[derive(Debug, PartialEq, Eq)]
    enum Verdict {
        Certified,
        Unverified { horizon: Option<u64> },
        Other,
    }

    fn verdict(result: &Result<BaseSpecId, SimError>) -> Verdict {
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
        let horizon = horizon_of(ChainUpgrades::mainnet(), &pin, &evidence(1_000, &entries));
        assert_eq!(horizon, 500);
    }

    #[test]
    fn l1_only_everest_bounds_the_horizon() {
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
        let horizon = base_certification_horizon(ChainConfig::mainnet(), &read);
        assert_eq!(horizon, everest, "certification stops where Everest starts");
        let refused = certify_base_window(ChainConfig::mainnet(), Some(&read), everest, everest);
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
        let tau = BASE_DENIM_TIMESTAMP + 86_400;
        let read = evidence(tau, &BASE_SCHEDULE_ATTESTED_ENTRIES);
        assert_eq!(
            base_certification_horizon(ChainConfig::mainnet(), &read),
            tau + BASE_SCHEDULE_NOTICE_FLOOR_SECS
        );
        let late = evidence(u64::MAX - 1, &BASE_SCHEDULE_ATTESTED_ENTRIES);
        assert_eq!(
            base_certification_horizon(ChainConfig::mainnet(), &late),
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

        assert_eq!(
            first_activation_above_ceiling(ChainUpgrades::mainnet()),
            None
        );
        let zenith = MainnetWithZenith(ChainUpgrades::mainnet(), 5_000);
        assert_eq!(first_activation_above_ceiling(&zenith), Some(5_000));

        let early = ChainUpgrades::new([
            (BaseUpgrade::Regolith, ForkCondition::Timestamp(1)),
            (BaseUpgrade::Fjord, ForkCondition::Timestamp(2)),
            (BaseUpgrade::Denim, ForkCondition::Timestamp(3)),
        ]);
        assert_eq!(
            first_activation_above_ceiling(&early),
            None,
            "activations up to Denim do not count"
        );
        let by_block = ChainUpgrades::new([(BaseUpgrade::Everest, ForkCondition::Block(7))]);
        assert_eq!(
            first_activation_above_ceiling(&by_block),
            Some(0),
            "an activation that cannot be placed in time counts from 0"
        );
    }

    #[test]
    fn no_evidence_never_certifies() {
        let t = BASE_DENIM_TIMESTAMP + 3_600;
        let refused = certify_base_window(ChainConfig::mainnet(), None, t, t);
        assert_eq!(verdict(&refused), Verdict::Unverified { horizon: None });
        let refused = refused_diag(None, t, t);
        assert_eq!(refused, Some(DiagCode::E7001));
    }

    fn refused_diag(
        evidence: Option<&BaseScheduleEvidence>,
        start: u64,
        end: u64,
    ) -> Option<DiagCode> {
        certify_base_window(ChainConfig::mainnet(), evidence, start, end)
            .err()
            .map(|err| err.diag_code())
    }

    #[test]
    fn window_boundary() {
        let attested = BaseScheduleEvidence::attested();
        let certify =
            |start, end| certify_base_window(ChainConfig::mainnet(), Some(&attested), start, end);
        let last = ATTESTED_HORIZON - 1;
        assert_eq!(
            certify(last, last).map(BaseSpecId::upgrade).ok(),
            Some(BaseUpgrade::Denim)
        );
        assert_eq!(
            certify(BASE_DENIM_TIMESTAMP, last)
                .map(BaseSpecId::upgrade)
                .ok(),
            Some(BaseUpgrade::Denim)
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
        // Review probe P6: block 0, the zero hash and `τ = u64::MAX` gave `H = u64::MAX`, so a
        // run at 1_900_000_000 certified Denim. Such a read is refused, and outside this crate
        // `new` does not exist (the `compile_fail` example on `BaseScheduleEvidence`).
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
        // Review probe P7: with the contract schedule and the execution ladder passed apart, a
        // pin and evidence that both scheduled Everest at τ + 2 h, checked against a ladder
        // without it, certified Denim at τ + 3 h. Now both come from one `ChainConfig`.
        let tau = BASE_SCHEDULE_ATTESTED_TIMESTAMP;
        let everest = tau + 7_200;
        let config = ChainConfig {
            everest_timestamp: Some(everest),
            ..ChainConfig::mainnet().clone()
        };
        assert_eq!(contract_schedule(&config).get(14), Some(&Some(everest)));
        let mut entries = BASE_SCHEDULE_ATTESTED_ENTRIES.to_vec();
        entries.push(everest);
        let read = evidence(tau, &entries);
        assert_eq!(base_certification_horizon(&config, &read), everest);
        assert!(
            matches!(
                certify_base_window(&config, Some(&read), tau + 10_800, tau + 10_800),
                Err(SimError::UnsupportedFork { .. })
            ),
            "Everest is active at τ + 3 h under that config, and it is past the ceiling"
        );
        assert_eq!(
            verdict(&certify_base_window(
                &config,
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
                &config,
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
        assert_eq!(pin.len(), BaseUpgrade::CONTRACT_VARIANTS.len());
        assert_eq!(pin.len(), 15);
        assert_eq!(pin.get(13), Some(&Some(BASE_DENIM_TIMESTAMP)));
        assert_eq!(pin.get(14), Some(&None));
        let mainnet = ChainUpgrades::mainnet();
        for (upgrade, pinned) in BaseUpgrade::CONTRACT_VARIANTS.iter().zip(&pin) {
            if upgrade.is_execution() {
                assert_eq!(
                    mainnet.fork_condition(*upgrade),
                    pinned.map_or(ForkCondition::Never, ForkCondition::Timestamp),
                    "{upgrade:?}: the contract schedule and the execution ladder disagree"
                );
            }
        }
    }

    #[test]
    fn attestation_agrees_with_the_pin() {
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
            base_certification_horizon(ChainConfig::mainnet(), &attested),
            ATTESTED_HORIZON
        );
    }

    /// One schedule entry of a generated read: a copy of the pin, unscheduled, or arbitrary.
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
            let resolved = resolve_base_spec(ChainUpgrades::mainnet(), timestamp);
            prop_assert!(resolved.is_ok(), "mainnet schedule resolved outside the ceiling");
            let upgrade = resolved.map(BaseSpecId::upgrade).ok();
            prop_assert_eq!(
                upgrade == Some(BaseUpgrade::Denim),
                timestamp >= BASE_DENIM_TIMESTAMP
            );
        }

        #[test]
        fn timestamps_before_fjord_never_resolve(timestamp in 0..BASE_FJORD_TIMESTAMP) {
            prop_assert!(resolve_base_spec(ChainUpgrades::mainnet(), timestamp).is_err());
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
                ChainConfig::mainnet(),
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
            let upgrades = ladder(fjord_to_denim, everest);
            let pin = contract_schedule_of(&upgrades);
            let entries = read_from(&pin, &choices);
            let read = evidence(tau, &entries);
            let e = t + window;

            let oracle_horizon = earliest_disagreement(&pin, &entries)
                .into_iter()
                .chain(everest)
                .fold(tau + BASE_SCHEDULE_NOTICE_FLOOR_SECS, u64::min);
            let expected = resolve_base_spec(&upgrades, t).is_ok() && e < oracle_horizon;
            let certified = certify_window(&upgrades, &pin, Some(&read), t, e);
            prop_assert_eq!(certified.is_ok(), expected);
            prop_assert!(certified.is_err() || e < tau + BASE_SCHEDULE_NOTICE_FLOOR_SECS);
            prop_assert!(certify_window(&upgrades, &pin, None, t, e).is_err());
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
}
