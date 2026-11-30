//! Explicit Ethereum Mainnet & Base Mainnet chain rules, hardfork resolution, and fee accounting
//! (`FC-08`, `SPEC-03 §2.2`).
//!
//! Uses closed enum dispatch ([`ChainSimulator`]) with ZERO `dyn` trait objects and NEVER silently
//! simulates Base or unsupported chains under Ethereum Mainnet rules.

use std::sync::Arc;

use alloy_consensus::{Header, SignableTransaction, TxEip1559};
use alloy_eips::eip2718::Encodable2718;
use alloy_eips::eip2930::AccessList;
use alloy_eips::eip7825::MAX_TX_GAS_LIMIT_OSAKA;
use alloy_eips::eip7840::BlobParams;
use alloy_evm::eth::spec::EthSpec;
use alloy_evm::{EvmEnv, spec_by_timestamp_and_block_number};
use alloy_hardforks::EthereumHardforks;
use alloy_primitives::{
    Address, B256, Bytes as AlloyBytes, Signature, TxKind, U256, address, b256,
};
use base_common_chains::{ChainUpgrades, Upgrades};
use base_common_evm::{BaseEvmFactory, BaseSpecId, BaseTransaction, BaseUpgrade, L1BlockInfo};
use hpm_domain::Chain;
use hpm_rpc::SnapshotHeader;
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

/// Minimum supported Base Mainnet timestamp (Fjord `2024-07-10T16:00:01Z`).
const MIN_BASE_TIMESTAMP: u64 = 1_720_627_201;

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
        EvmEnv::for_eth_block(
            consensus_header,
            EthSpec::mainnet(),
            Chain::EthereumMainnet.chain_id().0,
            Some(self.blob_params),
        )
    }
}

/// Base Mainnet execution context (`BaseEvmFactory`, `BaseSpecId::from_timestamp`, Fjord/Ecotone
/// L1 DA fee + Jovian operator fee + OP Stack fee vaults).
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
    /// Returns [`SimError::UnsupportedFork`] if `header.chain != Chain::Base`, if the timestamp
    /// precedes the supported Base Fjord fee schedule, or if the upgrade active at the timestamp is
    /// above the supported ceiling ([`is_supported_base_upgrade`]).
    pub fn from_header(
        header: SnapshotHeader,
        mode: SimulationBlockMode,
        beneficiary: Address,
        l1_fee_config: BaseL1FeeConfig,
    ) -> Result<Self, SimError> {
        if header.chain != Chain::Base {
            return Err(SimError::UnsupportedFork {
                chain: header.chain,
                timestamp: header.timestamp,
            });
        }
        let (block_number, timestamp, base_fee) = mode.resolve_block_fields(&header);
        if timestamp < MIN_BASE_TIMESTAMP {
            return Err(SimError::UnsupportedFork {
                chain: Chain::Base,
                timestamp,
            });
        }

        let spec_id = resolve_base_spec(ChainUpgrades::mainnet(), timestamp)?;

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
        let mut cfg = CfgEnv::new_with_spec(self.spec_id).with_chain_id(Chain::Base.chain_id().0);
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

    /// Computes exact Base Fjord/Ecotone L1 data fee and Jovian operator fee for a transaction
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
}

impl ChainSimulator {
    /// Constructs the exact chain-specific simulator context, failing closed with
    /// [`SimError::UnsupportedFork`] for any chain without a pinned EVM rule adapter (such as
    /// Optimism or Arbitrum) or unsupported hardfork timestamp (`FC-08`).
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
            Chain::Optimism | Chain::ArbitrumOne => Err(SimError::UnsupportedFork {
                chain: header.chain,
                timestamp: header.timestamp,
            }),
        }
    }

    /// Attaches an explicit `PREVRANDAO` value (distinct from `header.block_hash`, `FC-08`).
    #[must_use]
    pub fn with_prevrandao(self, prevrandao: B256) -> Self {
        match self {
            Self::EthereumMainnet(ctx) => Self::EthereumMainnet(ctx.with_prevrandao(prevrandao)),
            Self::BaseMainnet(ctx) => Self::BaseMainnet(ctx.with_prevrandao(prevrandao)),
        }
    }

    /// Returns the active [`Chain`].
    #[must_use]
    pub const fn chain(&self) -> Chain {
        match self {
            Self::EthereumMainnet(_) => Chain::EthereumMainnet,
            Self::BaseMainnet(_) => Chain::Base,
        }
    }

    /// Returns the effective block base fee in wei.
    #[must_use]
    pub const fn base_fee(&self) -> u64 {
        match self {
            Self::EthereumMainnet(ctx) => ctx.base_fee,
            Self::BaseMainnet(ctx) => ctx.base_fee,
        }
    }

    /// Returns the effective block number.
    #[must_use]
    pub const fn block_number(&self) -> u64 {
        match self {
            Self::EthereumMainnet(ctx) => ctx.block_number,
            Self::BaseMainnet(ctx) => ctx.block_number,
        }
    }

    /// Returns the effective block timestamp.
    #[must_use]
    pub const fn timestamp(&self) -> u64 {
        match self {
            Self::EthereumMainnet(ctx) => ctx.timestamp,
            Self::BaseMainnet(ctx) => ctx.timestamp,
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

/// Returns the [`BaseEvmFactory`] every Base simulation runs on: `BaseEvmFactory::new(None)`.
///
/// No static activation admin is wired. On a mainnet fork the activation flags and, from Cobalt
/// on, the state-backed admin are read from the activation registry's own storage, and the pinned
/// chain config has no admin for Denim
/// (`ChainConfig::activation_admin_address_for_upgrade_by_chain_id(8453, Denim)` is `None`).
/// Equal to `BaseEvmFactory::default()` at the pinned base commit.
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

/// Fields required to encode a deterministic EIP-2718 EIP-1559 envelope for Base L1 DA fee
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

/// Encodes a deterministic EIP-2718 EIP-1559 envelope for Base L1 DA fee estimation.
///
/// Uses a fixed 65-byte placeholder ECDSA signature (zero keys touched) so `BaseEvm` computes
/// accurate Fjord L1 DA fees over realistic RLP-encoded transaction bytes.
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
    use alloy_hardforks::ForkCondition;
    use base_common_chains::{BaseUpgradeExt, ChainConfig};
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::*;

    const BASE_MAINNET_CHAIN_ID: u64 = 8453;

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
        for refused in [
            BaseUpgrade::Ecotone,
            BaseUpgrade::Everest,
            BaseUpgrade::Zenith,
        ] {
            assert!(
                !is_supported_base_upgrade(refused),
                "{refused:?} must fail closed"
            );
        }
    }

    #[test]
    fn timestamp_constants_match_the_pinned_mainnet_schedule() {
        let schedule = ChainUpgrades::mainnet();
        for (upgrade, timestamp) in [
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
    fn a_scheduled_everest_fails_closed() {
        let everest_at = BASE_DENIM_TIMESTAMP + 86_400;
        let schedule = ChainUpgrades::new(
            BaseUpgrade::mainnet()
                .into_iter()
                .chain([(BaseUpgrade::Everest, ForkCondition::Timestamp(everest_at))]),
        );
        assert_eq!(
            resolve_base_spec(&schedule, everest_at - 1)
                .map(BaseSpecId::upgrade)
                .ok(),
            Some(BaseUpgrade::Denim),
            "the last second before Everest still resolves to Denim"
        );
        assert!(
            matches!(
                resolve_base_spec(&schedule, everest_at),
                Err(SimError::UnsupportedFork {
                    chain: Chain::Base,
                    timestamp
                }) if timestamp == everest_at
            ),
            "Everest is above the ceiling and must fail closed"
        );
    }

    #[test]
    fn evm_factory_wires_no_static_activation_admin() {
        assert_eq!(base_evm_factory().activation_admin_address(), None);
        assert_eq!(
            base_evm_factory().activation_admin_address(),
            BaseEvmFactory::default().activation_admin_address(),
            "the pipeline's `BaseEvmFactory::default()` must stay equal to `new(None)`"
        );
        assert_eq!(
            ChainConfig::activation_admin_address_for_upgrade_by_chain_id(
                BASE_MAINNET_CHAIN_ID,
                BaseUpgrade::Denim
            ),
            None,
            "the pinned chain config seeds no Denim activation admin"
        );
    }

    proptest! {
        #[test]
        fn every_mainnet_timestamp_from_fjord_resolves_inside_the_ceiling(
            timestamp in MIN_BASE_TIMESTAMP..=u64::MAX,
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
        fn timestamps_before_fjord_never_resolve(timestamp in 0..MIN_BASE_TIMESTAMP) {
            prop_assert!(resolve_base_spec(ChainUpgrades::mainnet(), timestamp).is_err());
        }
    }
}
