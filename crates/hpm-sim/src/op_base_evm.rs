//! Native `evm2 1.0.0` OP Stack / Base execution engine (`OpBaseEvmTypes`, `OpBaseSpecId`,
//! `OpBaseTxHooks`, `OpBasePrecompileProvider`, and zero-fee `Evm::call_tx` view helper).
//!
//! Uses engine-neutral `base_common_l1_fees::L1FeeParams`, `base_common_genesis::BaseUpgrade`, and
//! `base_common_flz` (`@990694f`) with ZERO `revm` or `base-common-evm` imports.
//!
//! All standard Base and Optimism `DeFi` transactions run 100% natively on `evm2 1.0.0`. If a Base
//! Beryl/Cobalt/Denim transaction unexpectedly reaches a native B20 token (`0xb2...`) or Base
//! registry precompile during execution, [`OpBasePrecompileProvider`] trips
//! [`OpBaseEvmExt::b20_fallback_triggered`] and aborts with [`HPM_B20_FALLBACK_FATAL`] so the
//! caller transparently re-executes that transaction via the quarantined `base_b20_fallback`
//! engine.

#![expect(
    clippy::redundant_pub_crate,
    reason = "crate-private engine module uses pub(crate) to satisfy workspace unreachable_pub lint"
)]

use std::borrow::Cow;
use std::cell::RefCell;
use std::sync::OnceLock;

use alloy_consensus::transaction::{Recovered, Transaction};
use alloy_consensus::{TxEip1559, TxEip2930, TxLegacy};
use alloy_eips::eip2718::Typed2718;
use alloy_eips::eip2930::AccessList;
use alloy_primitives::{Address, Bytes, TxKind, U256};
use base_common_flz::flz_compress_len;
use base_common_l1_fees::L1FeeParams;
use evm2::ethereum::{LazyTxEip7702, TxEnvelope, eip1559, eip2930, eip7702, legacy};
use evm2::evm::handler::{GasSettlement, TxHandlerHooks};
use evm2::evm::precompile::{PrecompileOutput, PrecompileProvider};
use evm2::evm::{PrewarmSet, TxResult};
use evm2::interpreter::{GasTracker, Message};
use evm2::precompiles::{
    BLS12_381_G1_MSM, BLS12_381_G2_MSM, BLS12_381_PAIRING, BN254_PAIR_ISTANBUL,
    MovePrecompileError, P256VERIFY, Precompile, PrecompileError, PrecompileHalt, PrecompileId,
    PrecompileMap, PrecompileResult, Precompiles, bls12_381, bn254,
};
use evm2::registry::{HandlerError, HandlerResult, TxRegistry, handler};
use evm2::{BaseEvmConfigSelector, Evm, EvmFeatures, EvmTypesHost, SpecId};

use crate::base_b20_fallback::{
    BASE_ACTIVATION_REGISTRY, BASE_B20_FACTORY, BASE_NONCE_MANAGER, BASE_POLICY_REGISTRY,
    BASE_TX_CONTEXT, is_b20_token_address, is_base_native_precompile_address,
};
use crate::chain_rules::{
    BASE_FEE_VAULT, BASE_L1_BLOCK_PREDEPLOY, BASE_L1_FEE_VAULT, BASE_OPERATOR_FEE_VAULT,
    BaseL1BlockInfo, BaseUpgradeId,
};
use crate::db::SimStateRead;
use crate::error::{HPM_B20_FALLBACK_FATAL, SimError};

/// Granite BN254 pairing precompile maximum input length in bytes.
pub(crate) const GRANITE_BN254_PAIR_MAX_INPUT: usize = 112_687;
/// Jovian BN254 pairing precompile maximum input length in bytes.
pub(crate) const JOVIAN_BN254_PAIR_MAX_INPUT: usize = 81_984;

/// Isthmus BLS12-381 G1 MSM precompile maximum input length in bytes.
pub(crate) const ISTHMUS_BLS_G1_MSM_MAX_INPUT: usize = 513_760;
/// Isthmus BLS12-381 G2 MSM precompile maximum input length in bytes.
pub(crate) const ISTHMUS_BLS_G2_MSM_MAX_INPUT: usize = 488_448;
/// Isthmus BLS12-381 pairing precompile maximum input length in bytes.
pub(crate) const ISTHMUS_BLS_PAIRING_MAX_INPUT: usize = 235_008;

/// Jovian BLS12-381 G1 MSM precompile maximum input length in bytes.
pub(crate) const JOVIAN_BLS_G1_MSM_MAX_INPUT: usize = 288_960;
/// Jovian BLS12-381 G2 MSM precompile maximum input length in bytes.
pub(crate) const JOVIAN_BLS_G2_MSM_MAX_INPUT: usize = 278_784;
/// Jovian BLS12-381 pairing precompile maximum input length in bytes.
pub(crate) const JOVIAN_BLS_PAIRING_MAX_INPUT: usize = 156_672;

/// OP Stack / Base runtime specification ID for `evm2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct OpBaseSpecId(pub(crate) BaseUpgradeId);

const FLZ_HTAB_LEN: usize = 8192;

struct FastLzScratch {
    htab: Option<Box<[u32; FLZ_HTAB_LEN]>>,
    next_base: u32,
}

impl FastLzScratch {
    fn new() -> Self {
        Self {
            htab: Box::<[u32; FLZ_HTAB_LEN]>::try_from(vec![0u32; FLZ_HTAB_LEN].into_boxed_slice())
                .ok(),
            next_base: 1,
        }
    }
}

thread_local! {
    static FLZ_SCRATCH: RefCell<FastLzScratch> = RefCell::new(FastLzScratch::new());
}

#[inline]
const fn flz_literals(r: u32, size: u32) -> u32 {
    let size = size.saturating_add(0x21u32.saturating_mul(r / 0x20));
    let rem = r % 0x20;
    if rem != 0 {
        size.saturating_add(rem).saturating_add(1)
    } else {
        size
    }
}

#[inline]
const fn flz_match(l: u32, size: u32) -> u32 {
    let l = l.saturating_sub(1);
    let size = size.saturating_add(3u32.saturating_mul(l / 262));
    if l % 262 >= 6 {
        size.saturating_add(3)
    } else {
        size.saturating_add(2)
    }
}

#[inline]
fn flz_hash(v: u32) -> usize {
    let [b0, b1, ..] = (u64::from(v).wrapping_mul(2_654_435_769) >> 19).to_le_bytes();
    usize::from(u16::from_le_bytes([b0, b1]) & 0x1fff)
}

#[inline]
fn flz_u24(input: &[u8], idx: usize) -> u32 {
    match input.get(idx..idx.wrapping_add(4)) {
        Some(&[b0, b1, b2, _]) => u32::from_le_bytes([b0, b1, b2, 0]),
        _ => 0,
    }
}

#[inline]
fn flz_cmp(input: &[u8], p: usize, q: usize, r_end: usize) -> u32 {
    let max_len = r_end.saturating_sub(q);
    let (Some(a), Some(b)) = (input.get(p..p.saturating_add(max_len)), input.get(q..r_end)) else {
        return 0;
    };
    let mut matched = 0usize;
    let (a_chunks, a_rem) = a.as_chunks::<8>();
    let (b_chunks, b_rem) = b.as_chunks::<8>();
    for (&ab, &bb) in a_chunks.iter().zip(b_chunks.iter()) {
        let diff = u64::from_le_bytes(ab) ^ u64::from_le_bytes(bb);
        if diff != 0 {
            let tz = usize::try_from(diff.trailing_zeros() >> 3).unwrap_or(0);
            return u32::try_from(matched.saturating_add(tz).saturating_add(1)).unwrap_or(u32::MAX);
        }
        matched = matched.saturating_add(8);
    }
    for (&ab, &bb) in a_rem.iter().zip(b_rem.iter()) {
        if ab != bb {
            return u32::try_from(matched.saturating_add(1)).unwrap_or(u32::MAX);
        }
        matched = matched.saturating_add(1);
    }
    u32::try_from(matched).unwrap_or(u32::MAX)
}

/// Bit-exact acceleration of `base_common_flz::flz_compress_len` that eliminates the 32 KiB
/// per-call stack zero-fill using a base-offset thread-local hash table (`17..=4096` B) or
/// zero-offset L1-hot scan (`> 4096` B), single-load `u24`, and 8-byte word-wise match extension.
#[must_use]
pub(crate) fn flz_compress_len_fast(input: &[u8]) -> u32 {
    let Ok(input_len_u32) = u32::try_from(input.len()) else {
        return flz_compress_len(input);
    };
    if input.len() <= 16 {
        return flz_literals(input_len_u32, 0);
    }
    if input.len() > 4096 {
        return flz_compress_len_large(input, input_len_u32);
    }
    let idx_limit = input_len_u32.saturating_sub(13);
    let Some(span) = input_len_u32.checked_add(1) else {
        return flz_compress_len(input);
    };
    FLZ_SCRATCH.with(|cell| {
        let Ok(mut scratch) = cell.try_borrow_mut() else {
            return flz_compress_len(input);
        };
        // Reset cleanly whenever `next_base + span` would overflow `u32` so every stored
        // `base + idx` stays strictly `< next_base <= u32::MAX` with zero wraparound aliasing.
        let base = if let Some(new_next) = scratch.next_base.checked_add(span) {
            let b = scratch.next_base;
            scratch.next_base = new_next;
            b
        } else {
            if let Some(htab) = scratch.htab.as_deref_mut() {
                htab.fill(0);
            }
            scratch.next_base = span.saturating_add(1);
            1
        };
        let Some(htab) = scratch.htab.as_deref_mut() else {
            return flz_compress_len(input);
        };
        let cmp_limit = usize::try_from(idx_limit.wrapping_add(9)).unwrap_or(0);
        let mut idx: u32 = 2;
        let mut anchor: u32 = 0;
        let mut size: u32 = 0;

        'outer: while idx < idx_limit {
            let r: u32;
            loop {
                let idx_usize = usize::try_from(idx).unwrap_or(0);
                let seq = flz_u24(input, idx_usize);
                let h = flz_hash(seq);
                let prev = htab.get_mut(h).map_or(0, |slot| {
                    let old = *slot;
                    *slot = base.wrapping_add(idx);
                    old
                });
                let candidate_r = if prev >= base {
                    prev.wrapping_sub(base)
                } else {
                    0
                };
                let distance = idx.wrapping_sub(candidate_r);
                idx = idx.wrapping_add(1);
                if idx >= idx_limit {
                    break 'outer;
                }
                if distance < 8192
                    && seq == flz_u24(input, usize::try_from(candidate_r).unwrap_or(0))
                {
                    r = candidate_r;
                    break;
                }
            }

            idx = idx.wrapping_sub(1);
            if idx > anchor {
                size = flz_literals(idx.wrapping_sub(anchor), size);
            }
            let p = usize::try_from(r.wrapping_add(3)).unwrap_or(0);
            let q = usize::try_from(idx.wrapping_add(3)).unwrap_or(0);
            let len = flz_cmp(input, p, q, cmp_limit);
            size = flz_match(len, size);

            let next1 = idx.wrapping_add(len);
            let h1 = flz_hash(flz_u24(input, usize::try_from(next1).unwrap_or(0)));
            if let Some(slot) = htab.get_mut(h1) {
                *slot = base.wrapping_add(next1);
            }
            let next2 = next1.wrapping_add(1);
            let h2 = flz_hash(flz_u24(input, usize::try_from(next2).unwrap_or(0)));
            if let Some(slot) = htab.get_mut(h2) {
                *slot = base.wrapping_add(next2);
            }
            idx = next2.wrapping_add(1);
            anchor = idx;
        }

        flz_literals(input_len_u32.wrapping_sub(anchor), size)
    })
}

/// Large-input (`> 4 KiB`) `FastLZ` length counter using zeroed thread-local hash table (zero
/// per-byte base-offset arithmetic) plus 8-byte word-wise match extension.
fn flz_compress_len_large(input: &[u8], input_len_u32: u32) -> u32 {
    let idx_limit = input_len_u32.saturating_sub(13);
    FLZ_SCRATCH.with(|cell| {
        let Ok(mut scratch) = cell.try_borrow_mut() else {
            return flz_compress_len(input);
        };
        // Reset next_base safely above every written index (`< input_len_u32`) so subsequent
        // small-input base-offset calls never see stale entries.
        scratch.next_base = input_len_u32.saturating_add(2);
        let Some(htab) = scratch.htab.as_deref_mut() else {
            return flz_compress_len(input);
        };
        htab.fill(0);

        let cmp_limit = usize::try_from(idx_limit.wrapping_add(9)).unwrap_or(0);
        let mut idx: u32 = 2;
        let mut anchor: u32 = 0;
        let mut size: u32 = 0;

        'outer: while idx < idx_limit {
            let r: u32;
            loop {
                let seq = flz_u24(input, usize::try_from(idx).unwrap_or(0));
                let h = flz_hash(seq);
                let candidate_r = htab.get_mut(h).map_or(0, |slot| {
                    let old = *slot;
                    *slot = idx;
                    old
                });
                let distance = idx.wrapping_sub(candidate_r);
                idx = idx.wrapping_add(1);
                if idx >= idx_limit {
                    break 'outer;
                }
                if distance < 8192
                    && seq == flz_u24(input, usize::try_from(candidate_r).unwrap_or(0))
                {
                    r = candidate_r;
                    break;
                }
            }

            idx = idx.wrapping_sub(1);
            if idx > anchor {
                size = flz_literals(idx.wrapping_sub(anchor), size);
            }
            let p = usize::try_from(r.wrapping_add(3)).unwrap_or(0);
            let q = usize::try_from(idx.wrapping_add(3)).unwrap_or(0);
            let len = flz_cmp(input, p, q, cmp_limit);
            size = flz_match(len, size);

            let next1 = idx.wrapping_add(len);
            let h1 = flz_hash(flz_u24(input, usize::try_from(next1).unwrap_or(0)));
            if let Some(slot) = htab.get_mut(h1) {
                *slot = next1;
            }
            let next2 = next1.wrapping_add(1);
            let h2 = flz_hash(flz_u24(input, usize::try_from(next2).unwrap_or(0)));
            if let Some(slot) = htab.get_mut(h2) {
                *slot = next2;
            }
            idx = next2.wrapping_add(1);
            anchor = idx;
        }

        flz_literals(input_len_u32.wrapping_sub(anchor), size)
    })
}

/// Computes exact post-Fjord scaled estimated tx size (`max(MIN_TX_SIZE_SCALED, fastlz * coef - intercept)`).
///
/// For any `input.len() <= 164`, `flz_compress_len(input) <= 170`, whose scaled estimate
/// (`99_619_400`) is strictly below `MIN_TX_SIZE_SCALED` (`100_000_000`), so the floor applies
/// directly in O(1) without scanning `input`.
#[must_use]
#[inline]
pub(crate) fn tx_estimated_size_fjord_fast(input: &[u8]) -> u64 {
    if input.len() <= 164 {
        return base_common_flz::MIN_TX_SIZE_SCALED;
    }
    base_common_flz::tx_estimated_size_fjord_from_fastlz_size(flz_compress_len_fast(input))
}

impl OpBaseSpecId {
    /// Creates an [`OpBaseSpecId`] for `upgrade`.
    #[must_use]
    #[inline]
    pub(crate) const fn new(upgrade: BaseUpgradeId) -> Self {
        Self(upgrade)
    }

    /// Returns the underlying [`BaseUpgradeId`].
    #[must_use]
    #[inline]
    pub(crate) const fn upgrade(self) -> BaseUpgradeId {
        self.0
    }

    /// Returns `true` iff `target` is active at or before `self`.
    #[must_use]
    #[inline]
    pub(crate) const fn is_enabled_in(self, target: BaseUpgradeId) -> bool {
        self.0.is_enabled_in(target)
    }
}

impl From<OpBaseSpecId> for SpecId {
    #[inline]
    fn from(spec: OpBaseSpecId) -> Self {
        spec.0.into_eth_spec().to_evm2()
    }
}

/// Controls OP Stack L1 DA and operator fee charging on an [`OpBaseTx`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OpBaseFeeMode {
    /// Standard L2 transaction carrying its EIP-2718 enveloped bytes for `FastLZ` / Ecotone L1 DA
    /// fee accounting, Isthmus/Jovian operator fee accounting, and fee-vault credits.
    Standard {
        /// Raw EIP-2718 encoded transaction bytes.
        enveloped_tx: Bytes,
    },
    /// Zero-fee read-only static view call executed via `Evm::call_tx` (skips L1/operator fees,
    /// `L1Block` predeploy reads, and fee-vault credits without requiring dummy EIP-1559 signing).
    StaticView,
}

/// Transaction payload dispatched through [`OpBaseEvmTypes`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OpBaseTx {
    /// Standard Ethereum typed transaction envelope.
    pub(crate) envelope: TxEnvelope,
    /// OP Stack fee-charging mode (`Standard` with EIP-2718 bytes, or `StaticView`).
    pub(crate) fee_mode: OpBaseFeeMode,
}

impl OpBaseTx {
    /// Builds a standard OP Stack / Base transaction carrying its EIP-2718 enveloped bytes.
    #[must_use]
    #[inline]
    pub(crate) const fn new(envelope: TxEnvelope, enveloped_tx: Bytes) -> Self {
        Self {
            envelope,
            fee_mode: OpBaseFeeMode::Standard { enveloped_tx },
        }
    }

    /// Builds a zero-fee static view transaction for `Evm::call_tx`.
    #[must_use]
    #[inline]
    pub(crate) const fn static_view(envelope: TxEnvelope) -> Self {
        Self {
            envelope,
            fee_mode: OpBaseFeeMode::StaticView,
        }
    }

    /// Returns the EIP-2718 enveloped bytes when [`Self::fee_mode`] is [`OpBaseFeeMode::Standard`].
    #[must_use]
    #[inline]
    pub(crate) fn enveloped_tx(&self) -> Option<&[u8]> {
        match &self.fee_mode {
            OpBaseFeeMode::Standard { enveloped_tx } => Some(enveloped_tx.as_ref()),
            OpBaseFeeMode::StaticView => None,
        }
    }

    #[inline]
    pub(crate) const fn as_legacy(&self) -> Option<&TxLegacy> {
        self.envelope.as_legacy()
    }

    #[inline]
    pub(crate) const fn as_eip2930(&self) -> Option<&TxEip2930> {
        self.envelope.as_eip2930()
    }

    #[inline]
    pub(crate) const fn as_eip1559(&self) -> Option<&TxEip1559> {
        self.envelope.as_eip1559()
    }

    #[inline]
    pub(crate) const fn as_eip7702(&self) -> Option<&LazyTxEip7702> {
        self.envelope.as_eip7702()
    }

    /// Computes the maximum L2 upfront balance requirement (`gas_limit * max_fee + value`)
    /// mirroring OP Stack / Base pre-execution balance validation (type-3 blob txs are rejected
    /// on L2).
    #[must_use]
    pub(crate) fn max_gas_plus_value(&self) -> U256 {
        let gas_limit = U256::from(self.envelope.gas_limit());
        let max_fee = U256::from(self.envelope.max_fee_per_gas());
        gas_limit
            .saturating_mul(max_fee)
            .saturating_add(self.envelope.value())
    }
}

impl Typed2718 for OpBaseTx {
    #[inline]
    fn ty(&self) -> u8 {
        self.envelope.ty()
    }
}

/// Block-level extension data stored on `BlockEnv<OpBaseEvmTypes>`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct OpBaseBlockEnvExt {
    /// Explicit L1 fee parameters (when configured via `BaseL1FeeConfig::Explicit`). When `None`,
    /// [`OpBaseTxHooks`] loads parameters lazily from the `L1Block` predeploy (`0x4200...0015`).
    pub(crate) explicit_l1_params: Option<L1FeeParams>,
    /// `true` for Base Mainnet (`chain_id = 8453`), `false` for Optimism Mainnet (`chain_id = 10`).
    /// Controls Base Beryl/Cobalt/Denim B20 precompile interception.
    pub(crate) is_base_mainnet: bool,
}

/// Transaction-result extension carrying settled OP Stack L1 DA and operator fees.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct OpBaseTxResultExt {
    /// Settled L1 data-availability fee credited to [`BASE_L1_FEE_VAULT`].
    pub(crate) l1_fee_wei: U256,
    /// Settled Isthmus/Jovian operator fee credited to [`BASE_OPERATOR_FEE_VAULT`].
    pub(crate) operator_fee_wei: U256,
}

/// Per-EVM extension state tracking cached `L1Block` fee parameters, active transaction fees, and
/// whether execution tripped a Base B20 fallback sentinel.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct OpBaseEvmExt {
    /// L2 block number for which `cached_l1_params` was loaded.
    pub(crate) cached_l1_block: Option<U256>,
    /// Cached `L1FeeParams` for `cached_l1_block`.
    pub(crate) cached_l1_params: Option<L1FeeParams>,
    /// Active transaction's L1 DA fee charged upfront in `before_execution`.
    pub(crate) active_l1_fee: U256,
    /// Active transaction's maximum operator fee (`gas_limit`) charged upfront in `before_execution`.
    pub(crate) active_operator_fee_max: U256,
    /// Active transaction's cached `FastLZ` compressed envelope size (post-Fjord) so any Base B20
    /// fallback avoids re-running `flz_compress_len` on the identical envelope bytes.
    pub(crate) active_fastlz_size: Option<u32>,
    /// Active transaction's resolved `L1FeeParams` for settlement refund calculation.
    pub(crate) active_params: Option<L1FeeParams>,
    /// Last settled transaction's `(l1_fee_wei, operator_fee_wei)`.
    pub(crate) last_settled_fees: OpBaseTxResultExt,
    /// Set to `true` when [`OpBasePrecompileProvider`] intercepts a Base B20/registry precompile.
    pub(crate) b20_fallback_triggered: bool,
}

impl OpBaseEvmExt {
    /// Clears transient per-transaction fee bookkeeping and fallback trigger state.
    pub(crate) const fn clear_current_tx(&mut self) {
        self.active_l1_fee = U256::ZERO;
        self.active_operator_fee_max = U256::ZERO;
        self.active_fastlz_size = None;
        self.active_params = None;
        self.b20_fallback_triggered = false;
    }
}

/// Custom `evm2` type family for OP Stack & Base execution.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct OpBaseEvmTypes;

impl EvmTypesHost for OpBaseEvmTypes {
    type ConfigSelector = BaseEvmConfigSelector;
    type SpecId = OpBaseSpecId;
    type Tx = OpBaseTx;
    type EvmExt = OpBaseEvmExt;
    type MessageExt = ();
    type MessageResultExt = ();
    type TxEnvExt = ();
    type TxResultExt = OpBaseTxResultExt;
    type BlockEnvExt = OpBaseBlockEnvExt;
    type Host<'a> = Evm<'a, Self>;
}

/// Static transaction hooks implementing OP Stack & Base L1 DA fee validation, upfront debit,
/// Isthmus/Jovian operator fee refund, and three-vault settlement (`L1FeeVault`, `BaseFeeVault`,
/// `OperatorFeeVault`).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct OpBaseTxHooks;

impl TxHandlerHooks<OpBaseEvmTypes> for OpBaseTxHooks {
    fn before_execution(
        host: &mut Evm<'_, OpBaseEvmTypes>,
        envelope: &OpBaseTx,
        caller: Address,
        upfront_fee: U256,
    ) -> HandlerResult<()> {
        host.ext_mut().clear_current_tx();

        if !host.feature(EvmFeatures::FEE_CHARGE) {
            return Ok(());
        }

        let Some(enveloped_tx) = envelope.enveloped_tx() else {
            // StaticView: charge zero L1/operator fees and skip predeploy reads.
            evm2::ethereum::charge_upfront(host, caller, upfront_fee)?;
            return Ok(());
        };

        let spec = host.config_spec_id();
        let params = resolve_l1_fee_params(host, spec)?;
        let upgrade = spec.0.to_base_upgrade();
        let (l1_fee, fastlz_size) = if spec.is_enabled_in(BaseUpgradeId::Fjord)
            && !enveloped_tx.is_empty()
            && enveloped_tx.first() != Some(&0x7E)
        {
            let has_nonzero_l1_price = !params.l1_base_fee.is_zero()
                || !params.l1_blob_base_fee.unwrap_or_default().is_zero();
            if has_nonzero_l1_price {
                let flz_size = flz_compress_len_fast(enveloped_tx);
                (
                    params.calculate_tx_l1_cost_fjord_with_fastlz_size(enveloped_tx, flz_size),
                    Some(flz_size),
                )
            } else {
                (U256::ZERO, None)
            }
        } else {
            (params.calculate_tx_l1_cost(enveloped_tx, upgrade), None)
        };
        let op_fee_max = if spec.is_enabled_in(BaseUpgradeId::Isthmus) {
            params.operator_fee_charge(
                enveloped_tx,
                U256::from(envelope.envelope.gas_limit()),
                upgrade,
            )
        } else {
            U256::ZERO
        };

        let additional_cost = l1_fee.saturating_add(op_fee_max);
        let max_required = envelope
            .max_gas_plus_value()
            .saturating_add(additional_cost);
        let total_upfront = upfront_fee.saturating_add(additional_cost);
        let check_balance = host.feature(EvmFeatures::BALANCE_CHECK);

        {
            let mut caller_account = host.state_mut().account(&caller)?;
            let balance = caller_account.balance();
            if check_balance && (balance < max_required || balance < total_upfront) {
                return Err(HandlerError::InsufficientFunds {
                    fee: max_required.max(total_upfront),
                    balance,
                });
            }
            let new_balance = if check_balance {
                balance
                    .checked_sub(total_upfront)
                    .ok_or(HandlerError::InsufficientFunds {
                        fee: total_upfront,
                        balance,
                    })?
            } else {
                balance.saturating_sub(total_upfront)
            };
            caller_account.set_balance(new_balance);
        }

        let ext = host.ext_mut();
        ext.active_l1_fee = l1_fee;
        ext.active_operator_fee_max = op_fee_max;
        ext.active_fastlz_size = fastlz_size;
        ext.active_params = Some(params);
        Ok(())
    }

    fn settle_transaction(
        host: &mut Evm<'_, OpBaseEvmTypes>,
        envelope: &OpBaseTx,
        gas: GasSettlement<OpBaseEvmTypes>,
    ) -> HandlerResult<TxResult<OpBaseEvmTypes>> {
        let caller = gas.caller;
        let basefee = host.block().basefee;
        let mut result = evm2::ethereum::default_settle_gas(host, gas)?;

        if host.feature(EvmFeatures::FEE_CHARGE)
            && let Some(enveloped_tx) = envelope.enveloped_tx()
        {
            let spec = host.config_spec_id();
            let upgrade = spec.0.to_base_upgrade();
            let gas_used = result.tx_gas_used();
            let l1_fee = host.ext().active_l1_fee;
            let op_fee_max = host.ext().active_operator_fee_max;
            let params = match host.ext().active_params {
                Some(cached) => cached,
                None => resolve_l1_fee_params(host, spec)?,
            };

            let op_fee_used = if spec.is_enabled_in(BaseUpgradeId::Isthmus) {
                params.operator_fee_charge(enveloped_tx, U256::from(gas_used), upgrade)
            } else {
                U256::ZERO
            };
            let op_fee_refund = op_fee_max.saturating_sub(op_fee_used);
            if !op_fee_refund.is_zero() {
                host.state_mut()
                    .account(&caller)?
                    .add_balance(op_fee_refund);
            }

            let base_fee_amount = basefee.saturating_mul(U256::from(gas_used));
            for (vault, amount) in [
                (BASE_L1_FEE_VAULT, l1_fee),
                (BASE_FEE_VAULT, base_fee_amount),
                (BASE_OPERATOR_FEE_VAULT, op_fee_used),
            ] {
                host.state_mut().account(&vault)?.add_balance(amount);
            }

            let settled = OpBaseTxResultExt {
                l1_fee_wei: l1_fee,
                operator_fee_wei: op_fee_used,
            };
            result.ext = settled;
            host.ext_mut().last_settled_fees = settled;
        } else {
            host.ext_mut().last_settled_fees = OpBaseTxResultExt::default();
        }

        host.ext_mut().active_l1_fee = U256::ZERO;
        host.ext_mut().active_operator_fee_max = U256::ZERO;
        host.ext_mut().active_params = None;
        Ok(result)
    }
}

/// Resolves active [`L1FeeParams`] either from explicit block-env configuration or lazily from the
/// `L1Block` predeploy (`0x4200...0015`) via untracked storage reads.
fn resolve_l1_fee_params(
    host: &mut Evm<'_, OpBaseEvmTypes>,
    spec: OpBaseSpecId,
) -> HandlerResult<L1FeeParams> {
    if let Some(explicit) = host.block().ext.explicit_l1_params {
        return Ok(explicit);
    }
    let block_number = host.block().number;
    if host.ext().cached_l1_block == Some(block_number)
        && let Some(cached) = host.ext().cached_l1_params
    {
        return Ok(cached);
    }

    let loaded = load_l1_fee_params_from_predeploy(host, spec)?;
    let ext = host.ext_mut();
    ext.cached_l1_block = Some(block_number);
    ext.cached_l1_params = Some(loaded);
    Ok(loaded)
}

/// Reads exact OP Stack / Base `L1Block` (`0x4200...0015`) predeploy storage slots (`1`, `3`, `5`,
/// `6`, `7`, `8`) via `evm.state_mut().storage_slot_untracked` so EIP-2929 warm state and
/// transaction diffs remain untouched.
fn load_l1_fee_params_from_predeploy(
    host: &mut Evm<'_, OpBaseEvmTypes>,
    spec: OpBaseSpecId,
) -> HandlerResult<L1FeeParams> {
    let l1_base_fee = host
        .state_mut()
        .storage_slot_untracked(&BASE_L1_BLOCK_PREDEPLOY, &BaseL1BlockInfo::L1_BASE_FEE_SLOT)?;

    if !spec.is_enabled_in(BaseUpgradeId::Ecotone) {
        let l1_base_fee_scalar = host
            .state_mut()
            .storage_slot_untracked(&BASE_L1_BLOCK_PREDEPLOY, &BaseL1BlockInfo::L1_SCALAR_SLOT)?;
        let l1_fee_overhead = host
            .state_mut()
            .storage_slot_untracked(&BASE_L1_BLOCK_PREDEPLOY, &BaseL1BlockInfo::L1_OVERHEAD_SLOT)?;
        return Ok(L1FeeParams {
            l1_base_fee,
            l1_fee_overhead: Some(l1_fee_overhead),
            l1_base_fee_scalar,
            ..L1FeeParams::default()
        });
    }

    let l1_blob_base_fee = host.state_mut().storage_slot_untracked(
        &BASE_L1_BLOCK_PREDEPLOY,
        &BaseL1BlockInfo::ECOTONE_L1_BLOB_BASE_FEE_SLOT,
    )?;
    let ecotone_scalars_word = host
        .state_mut()
        .storage_slot_untracked(
            &BASE_L1_BLOCK_PREDEPLOY,
            &BaseL1BlockInfo::ECOTONE_L1_FEE_SCALARS_SLOT,
        )?
        .to_be_bytes::<32>();

    let l1_base_fee_scalar = slice_be_u256(
        &ecotone_scalars_word,
        BaseL1BlockInfo::BASE_FEE_SCALAR_OFFSET,
        4,
    );
    let l1_blob_base_fee_scalar = slice_be_u256(
        &ecotone_scalars_word,
        BaseL1BlockInfo::BLOB_BASE_FEE_SCALAR_OFFSET,
        4,
    );
    let empty_ecotone_scalars = l1_blob_base_fee_scalar.is_zero()
        && ecotone_scalars_word
            .get(
                BaseL1BlockInfo::BASE_FEE_SCALAR_OFFSET
                    ..BaseL1BlockInfo::BLOB_BASE_FEE_SCALAR_OFFSET.saturating_add(4),
            )
            .is_some_and(|slice| slice == BaseL1BlockInfo::EMPTY_SCALARS);
    let l1_fee_overhead =
        if empty_ecotone_scalars {
            Some(host.state_mut().storage_slot_untracked(
                &BASE_L1_BLOCK_PREDEPLOY,
                &BaseL1BlockInfo::L1_OVERHEAD_SLOT,
            )?)
        } else {
            None
        };

    let (operator_fee_scalar, operator_fee_constant, da_footprint_gas_scalar) = if spec
        .is_enabled_in(BaseUpgradeId::Isthmus)
    {
        let op_word = host
            .state_mut()
            .storage_slot_untracked(
                &BASE_L1_BLOCK_PREDEPLOY,
                &BaseL1BlockInfo::OPERATOR_FEE_SCALARS_SLOT,
            )?
            .to_be_bytes::<32>();
        let scalar = slice_be_u256(&op_word, BaseL1BlockInfo::OPERATOR_FEE_SCALAR_OFFSET, 4);
        let constant = slice_be_u256(&op_word, BaseL1BlockInfo::OPERATOR_FEE_CONSTANT_OFFSET, 8);
        let da_scalar = if spec.is_enabled_in(BaseUpgradeId::Jovian) {
            Some(slice_be_u256(
                &op_word,
                BaseL1BlockInfo::DA_FOOTPRINT_GAS_SCALAR_OFFSET,
                2,
            ))
        } else {
            None
        };
        (Some(scalar), Some(constant), da_scalar)
    } else {
        (None, None, None)
    };

    Ok(L1FeeParams {
        l1_base_fee,
        l1_fee_overhead,
        l1_base_fee_scalar,
        l1_blob_base_fee: Some(l1_blob_base_fee),
        l1_blob_base_fee_scalar: Some(l1_blob_base_fee_scalar),
        operator_fee_scalar,
        operator_fee_constant,
        empty_ecotone_scalars,
        da_footprint_gas_scalar,
    })
}

#[inline]
fn slice_be_u256(word: &[u8; 32], start: usize, len: usize) -> U256 {
    word.get(start..start.saturating_add(len))
        .map_or(U256::ZERO, U256::from_be_slice)
}

/// Resolves OP Stack / Base `L1Block` (`0x4200...0015`) fee parameters directly from an immutable
/// `L0` [`SimStateRead`] backend so parallel finalists on one pinned block can share them.
pub(crate) fn load_l1_fee_params_from_state<D: SimStateRead>(
    state: &D,
    spec: OpBaseSpecId,
) -> Result<L1FeeParams, SimError> {
    let l1_base_fee =
        state.storage_at(BASE_L1_BLOCK_PREDEPLOY, BaseL1BlockInfo::L1_BASE_FEE_SLOT)?;

    if !spec.is_enabled_in(BaseUpgradeId::Ecotone) {
        let l1_base_fee_scalar =
            state.storage_at(BASE_L1_BLOCK_PREDEPLOY, BaseL1BlockInfo::L1_SCALAR_SLOT)?;
        let l1_fee_overhead =
            state.storage_at(BASE_L1_BLOCK_PREDEPLOY, BaseL1BlockInfo::L1_OVERHEAD_SLOT)?;
        return Ok(L1FeeParams {
            l1_base_fee,
            l1_fee_overhead: Some(l1_fee_overhead),
            l1_base_fee_scalar,
            ..L1FeeParams::default()
        });
    }

    let l1_blob_base_fee = state.storage_at(
        BASE_L1_BLOCK_PREDEPLOY,
        BaseL1BlockInfo::ECOTONE_L1_BLOB_BASE_FEE_SLOT,
    )?;
    let ecotone_scalars_word = state
        .storage_at(
            BASE_L1_BLOCK_PREDEPLOY,
            BaseL1BlockInfo::ECOTONE_L1_FEE_SCALARS_SLOT,
        )?
        .to_be_bytes::<32>();

    let l1_base_fee_scalar = slice_be_u256(
        &ecotone_scalars_word,
        BaseL1BlockInfo::BASE_FEE_SCALAR_OFFSET,
        4,
    );
    let l1_blob_base_fee_scalar = slice_be_u256(
        &ecotone_scalars_word,
        BaseL1BlockInfo::BLOB_BASE_FEE_SCALAR_OFFSET,
        4,
    );
    let empty_ecotone_scalars = l1_blob_base_fee_scalar.is_zero()
        && ecotone_scalars_word
            .get(
                BaseL1BlockInfo::BASE_FEE_SCALAR_OFFSET
                    ..BaseL1BlockInfo::BLOB_BASE_FEE_SCALAR_OFFSET.saturating_add(4),
            )
            .is_some_and(|slice| slice == BaseL1BlockInfo::EMPTY_SCALARS);
    let l1_fee_overhead = if empty_ecotone_scalars {
        Some(state.storage_at(BASE_L1_BLOCK_PREDEPLOY, BaseL1BlockInfo::L1_OVERHEAD_SLOT)?)
    } else {
        None
    };

    let (operator_fee_scalar, operator_fee_constant, da_footprint_gas_scalar) = if spec
        .is_enabled_in(BaseUpgradeId::Isthmus)
    {
        let op_word = state
            .storage_at(
                BASE_L1_BLOCK_PREDEPLOY,
                BaseL1BlockInfo::OPERATOR_FEE_SCALARS_SLOT,
            )?
            .to_be_bytes::<32>();
        let scalar = slice_be_u256(&op_word, BaseL1BlockInfo::OPERATOR_FEE_SCALAR_OFFSET, 4);
        let constant = slice_be_u256(&op_word, BaseL1BlockInfo::OPERATOR_FEE_CONSTANT_OFFSET, 8);
        let da_scalar = if spec.is_enabled_in(BaseUpgradeId::Jovian) {
            Some(slice_be_u256(
                &op_word,
                BaseL1BlockInfo::DA_FOOTPRINT_GAS_SCALAR_OFFSET,
                2,
            ))
        } else {
            None
        };
        (Some(scalar), Some(constant), da_scalar)
    } else {
        (None, None, None)
    };

    Ok(L1FeeParams {
        l1_base_fee,
        l1_fee_overhead,
        l1_base_fee_scalar,
        l1_blob_base_fee: Some(l1_blob_base_fee),
        l1_blob_base_fee_scalar: Some(l1_blob_base_fee_scalar),
        operator_fee_scalar,
        operator_fee_constant,
        empty_ecotone_scalars,
        da_footprint_gas_scalar,
    })
}

/// Distinguishes Base Mainnet from Optimism Mainnet for OP Stack precompile caching.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum OpBaseChainKind {
    BaseMainnet,
    Optimism,
}

const OP_BASE_PRECOMPILE_CACHE_LEN: usize = BaseUpgradeId::VARIANTS.len() * 2;

/// Returns the cached immutable OP Stack / Base precompile address list for `(upgrade, chain_kind)`
/// (`OnceLock`, zero per-transaction allocations).
#[must_use]
pub(crate) fn cached_op_base_precompile_addresses(
    upgrade: BaseUpgradeId,
    chain_kind: OpBaseChainKind,
) -> &'static [Address] {
    static CACHE: [OnceLock<Box<[Address]>>; OP_BASE_PRECOMPILE_CACHE_LEN] =
        [const { OnceLock::new() }; OP_BASE_PRECOMPILE_CACHE_LEN];
    let is_base = matches!(chain_kind, OpBaseChainKind::BaseMainnet);
    let idx = upgrade
        .index()
        .saturating_mul(2)
        .saturating_add(usize::from(is_base));
    if let Some(slot) = CACHE.get(idx) {
        return slot
            .get_or_init(|| {
                OpBasePrecompileProvider::new(OpBaseSpecId::new(upgrade), is_base)
                    .addresses()
                    .into_boxed_slice()
            })
            .as_ref();
    }
    &[]
}

const OP_BASE_TX_REGISTRY_CACHE_LEN: usize = 4;

const fn op_base_tx_registry_bucket(base_spec: SpecId) -> usize {
    if base_spec.enables(SpecId::PRAGUE) {
        3
    } else if base_spec.enables(SpecId::LONDON) {
        2
    } else if base_spec.enables(SpecId::BERLIN) {
        1
    } else {
        0
    }
}

fn build_op_base_tx_registry(
    base_spec: SpecId,
) -> TxRegistry<OpBaseEvmTypes, TxResult<OpBaseEvmTypes>> {
    let mut registry = TxRegistry::new().with_handler(
        0,
        OpBaseTx::as_legacy,
        handler(
            legacy::prepare_with_hooks::<OpBaseEvmTypes, OpBaseTxHooks>,
            legacy::execute_prepared::<OpBaseEvmTypes, OpBaseTxHooks>,
        ),
    );

    if base_spec.enables(SpecId::BERLIN) {
        registry.register(
            1,
            OpBaseTx::as_eip2930,
            handler(
                eip2930::prepare_with_hooks::<OpBaseEvmTypes, OpBaseTxHooks>,
                eip2930::execute_prepared::<OpBaseEvmTypes, OpBaseTxHooks>,
            ),
        );
    }
    if base_spec.enables(SpecId::LONDON) {
        registry.register(
            2,
            OpBaseTx::as_eip1559,
            handler(
                eip1559::prepare_with_hooks::<OpBaseEvmTypes, OpBaseTxHooks>,
                eip1559::execute_prepared::<OpBaseEvmTypes, OpBaseTxHooks>,
            ),
        );
    }
    if base_spec.enables(SpecId::PRAGUE) {
        registry.register(
            4,
            OpBaseTx::as_eip7702,
            handler(
                eip7702::prepare_with_hooks::<OpBaseEvmTypes, OpBaseTxHooks>,
                eip7702::execute_prepared::<OpBaseEvmTypes, OpBaseTxHooks>,
            ),
        );
    }

    registry
}

/// Builds (or returns a cached `Arc`-shared) OP Stack / Base `evm2` transaction registry over
/// L2-supported Ethereum types (`0`, `1`, `2`, `4`) using [`OpBaseTxHooks`].
///
/// EIP-4844 type-3 blob transactions are intentionally omitted: Base and Optimism L2 consensus
/// envelopes reject blob transactions.
#[must_use]
pub(crate) fn op_base_tx_registry(
    spec: OpBaseSpecId,
) -> TxRegistry<OpBaseEvmTypes, TxResult<OpBaseEvmTypes>> {
    static CACHE: [OnceLock<TxRegistry<OpBaseEvmTypes, TxResult<OpBaseEvmTypes>>>;
        OP_BASE_TX_REGISTRY_CACHE_LEN] = [const { OnceLock::new() }; OP_BASE_TX_REGISTRY_CACHE_LEN];
    let base_spec: SpecId = spec.into();
    let bucket = op_base_tx_registry_bucket(base_spec);
    if let Some(slot) = CACHE.get(bucket) {
        return slot
            .get_or_init(|| build_op_base_tx_registry(base_spec))
            .clone();
    }
    build_op_base_tx_registry(base_spec)
}

/// Builds a zero-fee static view transaction for `Evm::call_tx` without dummy EIP-1559 signing.
#[must_use]
pub(crate) fn build_op_base_view_tx(
    caller: Address,
    to: Address,
    calldata: Bytes,
    chain_id: u64,
    gas_limit: u64,
) -> Recovered<OpBaseTx> {
    let envelope = TxEnvelope::Eip1559(TxEip1559 {
        chain_id,
        nonce: 0,
        gas_limit,
        max_fee_per_gas: 0,
        max_priority_fee_per_gas: 0,
        to: TxKind::Call(to),
        value: U256::ZERO,
        access_list: AccessList::default(),
        input: calldata,
    });
    Recovered::new_unchecked(OpBaseTx::static_view(envelope), caller)
}

/// OP Stack & Base precompile provider enforcing exact upgrade-specific gas & input-length caps
/// and intercepting Base Beryl/Cobalt/Denim B20 & registry precompiles for quarantined fallback.
///
/// Upholds `TMPO19-25`: `addresses`, `warm_addresses`, `precompile_ids`, `contains`, and
/// `move_precompiles` reflect the exact active precompile set.
#[derive(Clone, Debug)]
pub(crate) struct OpBasePrecompileProvider {
    inner: Precompiles<OpBaseEvmTypes>,
    upgrade: BaseUpgradeId,
    is_base_mainnet: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpBaseChainFlavor {
    Optimism,
    BaseMainnet,
}

impl OpBaseChainFlavor {
    const fn is_base_mainnet(self) -> bool {
        matches!(self, Self::BaseMainnet)
    }

    const fn slot_offset(self) -> usize {
        match self {
            Self::Optimism => 0,
            Self::BaseMainnet => 1,
        }
    }
}

fn build_op_base_precompile_map(
    spec: OpBaseSpecId,
    flavor: OpBaseChainFlavor,
) -> PrecompileMap<OpBaseEvmTypes> {
    let is_base_mainnet = flavor.is_base_mainnet();
    let upgrade = spec.upgrade();
    let base_spec: SpecId = spec.into();
    let mut inner = Precompiles::<OpBaseEvmTypes>::base(base_spec);
    let map = inner.as_map_mut();

    // Fjord..=Jovian: RIP-7212 secp256r1 P256VERIFY at 3450 gas.
    // Azul+ inherits SpecId::OSAKA which already installs P256VERIFY_OSAKA (6900 gas) and
    // MODEXP_OSAKA.
    if upgrade.is_enabled_in(BaseUpgradeId::Fjord) && !upgrade.is_enabled_in(BaseUpgradeId::Azul) {
        map.insert(P256VERIFY::<OpBaseEvmTypes>());
    }

    // Granite..=Isthmus vs Jovian+: BN254 pairing input size caps.
    let bn254_addr = BN254_PAIR_ISTANBUL::<OpBaseEvmTypes>().address();
    if upgrade.is_enabled_in(BaseUpgradeId::Jovian) {
        map.insert(Precompile::new(
            bn254_addr,
            PrecompileId::Bn254Pairing,
            run_bn254_pair_jovian,
        ));
    } else if upgrade.is_enabled_in(BaseUpgradeId::Granite) {
        map.insert(Precompile::new(
            bn254_addr,
            PrecompileId::Bn254Pairing,
            run_bn254_pair_granite,
        ));
    }

    // Isthmus vs Jovian+: BLS12-381 G1 MSM, G2 MSM, and pairing input size caps.
    let g1_msm_addr = BLS12_381_G1_MSM::<OpBaseEvmTypes>().address();
    let g2_msm_addr = BLS12_381_G2_MSM::<OpBaseEvmTypes>().address();
    let pairing_addr = BLS12_381_PAIRING::<OpBaseEvmTypes>().address();
    if upgrade.is_enabled_in(BaseUpgradeId::Jovian) {
        map.insert(Precompile::new(
            g1_msm_addr,
            PrecompileId::Bls12G1Msm,
            run_bls_g1_msm_jovian,
        ));
        map.insert(Precompile::new(
            g2_msm_addr,
            PrecompileId::Bls12G2Msm,
            run_bls_g2_msm_jovian,
        ));
        map.insert(Precompile::new(
            pairing_addr,
            PrecompileId::Bls12Pairing,
            run_bls_pairing_jovian,
        ));
    } else if upgrade.is_enabled_in(BaseUpgradeId::Isthmus) {
        map.insert(Precompile::new(
            g1_msm_addr,
            PrecompileId::Bls12G1Msm,
            run_bls_g1_msm_isthmus,
        ));
        map.insert(Precompile::new(
            g2_msm_addr,
            PrecompileId::Bls12G2Msm,
            run_bls_g2_msm_isthmus,
        ));
        map.insert(Precompile::new(
            pairing_addr,
            PrecompileId::Bls12Pairing,
            run_bls_pairing_isthmus,
        ));
    }

    // Base Mainnet >= Beryl: register static native registry/factory addresses so EIP-2929
    // prewarming matches Base's PrecompilesMap and any call cleanly triggers the quarantined
    // B20 fallback engine.
    if is_base_mainnet && upgrade.is_enabled_in(BaseUpgradeId::Beryl) {
        map.insert(Precompile::new(
            BASE_B20_FACTORY,
            PrecompileId::custom("base:b20_factory"),
            trigger_b20_fallback,
        ));
        map.insert(Precompile::new(
            BASE_ACTIVATION_REGISTRY,
            PrecompileId::custom("base:activation_registry"),
            trigger_b20_fallback,
        ));
        map.insert(Precompile::new(
            BASE_POLICY_REGISTRY,
            PrecompileId::custom("base:policy_registry"),
            trigger_b20_fallback,
        ));
    }
    if is_base_mainnet && upgrade.is_enabled_in(BaseUpgradeId::Cobalt) {
        map.insert(Precompile::new(
            BASE_NONCE_MANAGER,
            PrecompileId::custom("base:nonce_manager"),
            trigger_b20_fallback,
        ));
        map.insert(Precompile::new(
            BASE_TX_CONTEXT,
            PrecompileId::custom("base:tx_context"),
            trigger_b20_fallback,
        ));
    }

    core::mem::take(map)
}

fn cached_op_base_precompile_map(
    spec: OpBaseSpecId,
    flavor: OpBaseChainFlavor,
) -> Option<&'static PrecompileMap<OpBaseEvmTypes>> {
    static CACHE: [OnceLock<PrecompileMap<OpBaseEvmTypes>>; OP_BASE_PRECOMPILE_CACHE_LEN] =
        [const { OnceLock::new() }; OP_BASE_PRECOMPILE_CACHE_LEN];
    let idx = spec
        .upgrade()
        .index()
        .saturating_mul(2)
        .saturating_add(flavor.slot_offset());
    CACHE
        .get(idx)
        .map(|slot| slot.get_or_init(|| build_op_base_precompile_map(spec, flavor)))
}

impl OpBasePrecompileProvider {
    /// Builds the exact OP Stack / Base precompile table for `(spec, is_base_mainnet)`,
    /// borrowing a statically cached [`PrecompileMap`] via `Cow::Borrowed` with zero per-session
    /// heap allocations.
    #[must_use]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "pub(crate) constructor synced with replay.rs; is_base_mainnet distinguishes Base B20 precompiles from Optimism"
    )]
    pub(crate) fn new(spec: OpBaseSpecId, is_base_mainnet: bool) -> Self {
        let upgrade = spec.upgrade();
        let flavor = if is_base_mainnet {
            OpBaseChainFlavor::BaseMainnet
        } else {
            OpBaseChainFlavor::Optimism
        };
        let inner = cached_op_base_precompile_map(spec, flavor).map_or_else(
            || Precompiles::new(Cow::Owned(build_op_base_precompile_map(spec, flavor))),
            |static_map| Precompiles::new(Cow::Borrowed(static_map)),
        );
        Self {
            inner,
            upgrade,
            is_base_mainnet,
        }
    }
}

impl PrecompileProvider<OpBaseEvmTypes> for OpBasePrecompileProvider {
    #[inline]
    fn addresses(&self) -> Vec<Address> {
        self.inner.addresses()
    }

    #[inline]
    fn warm_addresses(&self, warm: &mut PrewarmSet) {
        self.inner.warm_addresses(warm);
    }

    #[inline]
    fn precompile_ids(&self) -> Vec<(Address, PrecompileId)> {
        self.inner.precompile_ids()
    }

    #[inline]
    fn contains(&self, address: &Address) -> bool {
        if self.inner.contains(address) {
            return true;
        }
        self.is_base_mainnet
            && self.upgrade.is_enabled_in(BaseUpgradeId::Beryl)
            && is_b20_token_address(*address)
    }

    #[inline]
    fn move_precompiles(
        &mut self,
        moves: &[(Address, Address)],
    ) -> Result<(), MovePrecompileError> {
        self.inner.move_precompiles(moves)
    }

    #[inline]
    fn execute(
        &mut self,
        evm: &mut Evm<'_, OpBaseEvmTypes>,
        message: &Message<OpBaseEvmTypes>,
        gas: &mut GasTracker,
    ) -> Option<Result<PrecompileOutput, PrecompileError>> {
        if self.is_base_mainnet
            && is_base_native_precompile_address(self.upgrade, message.call_target)
        {
            return Some(trigger_b20_fallback(evm, message, gas));
        }
        self.inner.execute(evm, message, gas)
    }
}

fn trigger_b20_fallback(
    evm: &mut Evm<'_, OpBaseEvmTypes>,
    _message: &Message<OpBaseEvmTypes>,
    _gas: &mut GasTracker,
) -> PrecompileResult {
    evm.ext_mut().b20_fallback_triggered = true;
    Err(PrecompileError::from(HPM_B20_FALLBACK_FATAL))
}

fn run_bn254_pair_granite(
    evm: &mut Evm<'_, OpBaseEvmTypes>,
    message: &Message<OpBaseEvmTypes>,
    gas: &mut GasTracker,
) -> PrecompileResult {
    let input = evm.message_input(message);
    if input.len() > GRANITE_BN254_PAIR_MAX_INPUT {
        return Err(PrecompileError::Halt(PrecompileHalt::Bn254PairLength));
    }
    bn254::pair::run_istanbul(input, gas)
}

fn run_bn254_pair_jovian(
    evm: &mut Evm<'_, OpBaseEvmTypes>,
    message: &Message<OpBaseEvmTypes>,
    gas: &mut GasTracker,
) -> PrecompileResult {
    let input = evm.message_input(message);
    if input.len() > JOVIAN_BN254_PAIR_MAX_INPUT {
        return Err(PrecompileError::Halt(PrecompileHalt::Bn254PairLength));
    }
    bn254::pair::run_istanbul(input, gas)
}

fn run_bls_g1_msm_isthmus(
    evm: &mut Evm<'_, OpBaseEvmTypes>,
    message: &Message<OpBaseEvmTypes>,
    gas: &mut GasTracker,
) -> PrecompileResult {
    let input = evm.message_input(message);
    if input.len() > ISTHMUS_BLS_G1_MSM_MAX_INPUT {
        return Err(PrecompileError::Halt(
            PrecompileHalt::Bls12381G1MsmInputLength,
        ));
    }
    bls12_381::g1_msm::run(input, gas)
}

fn run_bls_g2_msm_isthmus(
    evm: &mut Evm<'_, OpBaseEvmTypes>,
    message: &Message<OpBaseEvmTypes>,
    gas: &mut GasTracker,
) -> PrecompileResult {
    let input = evm.message_input(message);
    if input.len() > ISTHMUS_BLS_G2_MSM_MAX_INPUT {
        return Err(PrecompileError::Halt(
            PrecompileHalt::Bls12381G2MsmInputLength,
        ));
    }
    bls12_381::g2_msm::run(input, gas)
}

fn run_bls_pairing_isthmus(
    evm: &mut Evm<'_, OpBaseEvmTypes>,
    message: &Message<OpBaseEvmTypes>,
    gas: &mut GasTracker,
) -> PrecompileResult {
    let input = evm.message_input(message);
    if input.len() > ISTHMUS_BLS_PAIRING_MAX_INPUT {
        return Err(PrecompileError::Halt(
            PrecompileHalt::Bls12381PairingInputLength,
        ));
    }
    bls12_381::pairing::run(input, gas)
}

fn run_bls_g1_msm_jovian(
    evm: &mut Evm<'_, OpBaseEvmTypes>,
    message: &Message<OpBaseEvmTypes>,
    gas: &mut GasTracker,
) -> PrecompileResult {
    let input = evm.message_input(message);
    if input.len() > JOVIAN_BLS_G1_MSM_MAX_INPUT {
        return Err(PrecompileError::Halt(
            PrecompileHalt::Bls12381G1MsmInputLength,
        ));
    }
    bls12_381::g1_msm::run(input, gas)
}

fn run_bls_g2_msm_jovian(
    evm: &mut Evm<'_, OpBaseEvmTypes>,
    message: &Message<OpBaseEvmTypes>,
    gas: &mut GasTracker,
) -> PrecompileResult {
    let input = evm.message_input(message);
    if input.len() > JOVIAN_BLS_G2_MSM_MAX_INPUT {
        return Err(PrecompileError::Halt(
            PrecompileHalt::Bls12381G2MsmInputLength,
        ));
    }
    bls12_381::g2_msm::run(input, gas)
}

fn run_bls_pairing_jovian(
    evm: &mut Evm<'_, OpBaseEvmTypes>,
    message: &Message<OpBaseEvmTypes>,
    gas: &mut GasTracker,
) -> PrecompileResult {
    let input = evm.message_input(message);
    if input.len() > JOVIAN_BLS_PAIRING_MAX_INPUT {
        return Err(PrecompileError::Halt(
            PrecompileHalt::Bls12381PairingInputLength,
        ));
    }
    bls12_381::pairing::run(input, gas)
}

#[cfg(test)]
mod tests {
    use core::num::NonZeroUsize;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use alloy_primitives::address;

    use super::*;

    const MAX_FLZ_TEST_WORKERS: usize = 12;

    #[test]
    fn op_base_precompile_provider_matches_upgrade_ladder() {
        let p256 = address!("0x0000000000000000000000000000000000000100");
        let bls_pairing = address!("0x000000000000000000000000000000000000000f");

        let ecotone =
            OpBasePrecompileProvider::new(OpBaseSpecId::new(BaseUpgradeId::Ecotone), true);
        assert!(!ecotone.contains(&p256));
        assert!(!ecotone.contains(&bls_pairing));

        let fjord = OpBasePrecompileProvider::new(OpBaseSpecId::new(BaseUpgradeId::Fjord), true);
        assert!(fjord.contains(&p256));
        assert!(!fjord.contains(&bls_pairing));

        let isthmus =
            OpBasePrecompileProvider::new(OpBaseSpecId::new(BaseUpgradeId::Isthmus), true);
        assert!(isthmus.contains(&p256));
        assert!(isthmus.contains(&bls_pairing));
        assert!(!isthmus.contains(&BASE_B20_FACTORY));

        let beryl = OpBasePrecompileProvider::new(OpBaseSpecId::new(BaseUpgradeId::Beryl), true);
        assert!(beryl.contains(&BASE_B20_FACTORY));
        assert!(beryl.contains(&BASE_ACTIVATION_REGISTRY));
        assert!(beryl.contains(&BASE_POLICY_REGISTRY));
        assert!(!beryl.contains(&BASE_NONCE_MANAGER));

        let denim = OpBasePrecompileProvider::new(OpBaseSpecId::new(BaseUpgradeId::Denim), true);
        assert!(denim.contains(&BASE_NONCE_MANAGER));
        assert!(denim.contains(&BASE_TX_CONTEXT));
        assert!(denim.contains(&address!("0xb200000000000000000000001122334455667788")));

        // Optimism Mainnet never intercepts Base-specific B20/registry precompiles.
        let op_azul = OpBasePrecompileProvider::new(OpBaseSpecId::new(BaseUpgradeId::Azul), false);
        assert!(!op_azul.contains(&BASE_B20_FACTORY));
    }

    #[test]
    fn view_tx_helper_sets_static_view_mode_without_dummy_envelope() {
        let caller = Address::repeat_byte(0xFE);
        let to = Address::repeat_byte(0x22);
        let tx = build_op_base_view_tx(
            caller,
            to,
            Bytes::from_static(&[0x70, 0xa0, 0x82, 0x31]),
            8453,
            2_000_000,
        );
        assert_eq!(tx.signer(), caller);
        assert_eq!(tx.inner().fee_mode, OpBaseFeeMode::StaticView);
        assert_eq!(tx.inner().enveloped_tx(), None);
        assert_eq!(tx.inner().ty(), 2);
    }

    fn verify_flz_slice(label: &str, len: usize, buf: &[u8]) -> Result<(), String> {
        let got_len = flz_compress_len_fast(buf);
        let ref_len = flz_compress_len(buf);
        if got_len != ref_len {
            return Err(format!(
                "{label} mismatch at len={len}: got={got_len} ref={ref_len}"
            ));
        }
        let got_fjord = tx_estimated_size_fjord_fast(buf);
        let ref_fjord = base_common_flz::tx_estimated_size_fjord(buf);
        if got_fjord != ref_fjord {
            return Err(format!(
                "{label} fjord mismatch at len={len}: got={got_fjord} ref={ref_fjord}"
            ));
        }
        Ok(())
    }

    fn verify_flz_length(
        len: usize,
        rand_buf: &[u8],
        zeros: &mut Vec<u8>,
        split_buf: &mut Vec<u8>,
    ) -> Result<(), String> {
        zeros.clear();
        zeros.resize(len, 0u8);
        verify_flz_slice("zeros", len, zeros)?;
        verify_flz_slice("random", len, rand_buf)?;

        split_buf.clear();
        split_buf.reserve(len);
        for i in 0..len {
            let b = match i % 4 {
                0 => 0xAA,
                1 => 0xBB,
                2 => 0xCC,
                _ => u8::try_from((i / 4) & 0xff).unwrap_or(0),
            };
            split_buf.push(b);
        }
        verify_flz_slice("split", len, split_buf)
    }

    #[test]
    fn flz_compress_len_fast_and_fjord_size_match_upstream_exhaustively() {
        let mut rng: u64 = 0x1234_5678_9abc_def0;
        let mut next_byte = || -> u8 {
            rng = rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            u8::try_from(rng >> 56).unwrap_or(0)
        };

        let mut lengths: Vec<usize> = (0..=220).collect();
        lengths.extend(4090..=4105);
        lengths.extend(8185..=8200);
        lengths.extend([1024, 2048, 16384, 32768]);

        // Generate all random payloads in exact deterministic LCG sequence, then verify
        // heaviest lengths first (LPT) across bounded worker threads.
        let mut cases: Vec<(usize, Vec<u8>)> = lengths
            .iter()
            .map(|&len| (len, (0..len).map(|_| next_byte()).collect()))
            .collect();
        cases.sort_by_key(|a| core::cmp::Reverse(a.0));

        let workers = std::thread::available_parallelism()
            .map_or(1, NonZeroUsize::get)
            .min(MAX_FLZ_TEST_WORKERS)
            .min(cases.len().max(1));
        let next_idx = AtomicUsize::new(0);
        let cases_ref = cases.as_slice();
        let run_worker = || -> Result<(), String> {
            let mut zeros = Vec::new();
            let mut split_buf = Vec::new();
            loop {
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                let Some((len, rand_buf)) = cases_ref.get(idx) else {
                    break;
                };
                verify_flz_length(*len, rand_buf, &mut zeros, &mut split_buf)?;
            }
            Ok(())
        };

        let first_err: Option<String> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers.saturating_sub(1));
            for _ in 1..workers {
                if let Ok(handle) = std::thread::Builder::new().spawn_scoped(scope, run_worker) {
                    handles.push(handle);
                }
            }
            let mut err = run_worker().err();
            for handle in handles {
                match handle.join() {
                    Ok(Err(e)) if err.is_none() => err = Some(e),
                    Err(_) if err.is_none() => {
                        err = Some("flz parity worker panicked".to_owned());
                    }
                    Ok(Ok(()) | Err(_)) | Err(_) => {}
                }
            }
            err
        });
        assert!(first_err.is_none(), "{first_err:?}");
    }

    #[test]
    fn flz_compress_len_fast_handles_u32_base_offset_wraparound_cleanly() {
        let small_a: Vec<u8> = (0..256usize)
            .map(|i| u8::try_from((i * 17 + 3) & 0xff).unwrap_or(0))
            .collect();
        let small_b: Vec<u8> = vec![0x42; 512];
        let boundary_4k: Vec<u8> = (0..4096usize)
            .map(|i| {
                if i % 16 < 8 {
                    0
                } else {
                    u8::try_from(i & 0xff).unwrap_or(0)
                }
            })
            .collect();
        let large_5k: Vec<u8> = (0..5000usize)
            .map(|i| u8::try_from((i * 29) & 0xff).unwrap_or(0))
            .collect();

        for start_base in [
            u32::MAX.saturating_sub(4097),
            u32::MAX.saturating_sub(4096),
            u32::MAX.saturating_sub(512),
            u32::MAX.saturating_sub(100),
            u32::MAX,
        ] {
            FLZ_SCRATCH.with(|cell| {
                let mut scratch = cell.borrow_mut();
                if let Some(htab) = scratch.htab.as_deref_mut() {
                    // Pre-poison every slot with the maximum valid stale epoch (`start_base - 1`)
                    // so any off-by-one comparison or missed wraparound reset fails loudly.
                    htab.fill(start_base.saturating_sub(1));
                }
                scratch.next_base = start_base;
            });

            for buf in [
                &small_a,
                &small_b,
                &boundary_4k,
                &large_5k,
                &small_a,
                &small_b,
            ] {
                assert_eq!(
                    flz_compress_len_fast(buf),
                    flz_compress_len(buf),
                    "wraparound mismatch for start_base={start_base}, len={}",
                    buf.len()
                );
            }

            // Confirm the wraparound cleanly reset `next_base` well below `u32::MAX`.
            FLZ_SCRATCH.with(|cell| {
                assert!(cell.borrow().next_base < 10_000);
            });
        }
    }
}
