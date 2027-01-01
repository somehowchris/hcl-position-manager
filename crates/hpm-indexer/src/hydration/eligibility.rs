//! Which pools a route may use, derived from the state that a snapshot holds.
//!
//! Three marks say so for a pool: its [`PoolFlags::ACTIVE`] flag and its membership in
//! `active_pools` and in `liquid_tier_pools`. Hydration sets all three. The refresh deltas move
//! `active_pools` for every pool whose pinned state they read. [`settle_eligibility`] does the rest,
//! from the snapshot alone, so that the marks need no journal rows and are as reversible as the
//! state they follow from.

#![expect(
    clippy::redundant_pub_crate,
    reason = "module-internal items are shared across hydration and delta sync"
)]

use alloy_primitives::U256;
use hpm_pool_state::{PoolFlags, PoolId, PoolKindTag, PoolSnapshot};

use super::is_native_clmm;
use super::refresh::native_protocol;

pub(super) const fn is_pair_funded(reserve0: u128, reserve1: u128) -> bool {
    reserve0 > 0 && reserve1 > 0
}

pub(super) fn is_clmm_funded(sqrt_price_x96: U256, liquidity: u128) -> bool {
    !sqrt_price_x96.is_zero() && liquidity > 0
}

pub(super) const fn is_pendle_funded(total_pt: i128, total_sy: i128, total_lp: i128) -> bool {
    total_pt > 0 && total_sy > 0 && total_lp > 0
}

/// Whether a pool that no refresh delta switches on and off holds liquidity. `None` for the others.
fn is_funded(snapshot: &PoolSnapshot, pool: PoolId, tag: PoolKindTag, row: usize) -> Option<bool> {
    match tag {
        PoolKindTag::UniV2 if native_protocol(snapshot, pool).is_none() => {
            let table = &snapshot.uni_v2;
            Some(is_pair_funded(
                *table.reserve0.get(row)?,
                *table.reserve1.get(row)?,
            ))
        }
        PoolKindTag::UniV3
            if !is_native_clmm(&snapshot.uni_v3, row)
                && native_protocol(snapshot, pool).is_none() =>
        {
            let table = &snapshot.uni_v3;
            Some(is_clmm_funded(
                table.sqrt_price_x96.get(row)?.to_u256(),
                *table.liquidity.get(row)?,
            ))
        }
        PoolKindTag::Pendle => {
            let table = &snapshot.pendle;
            Some(is_pendle_funded(
                *table.total_pt.get(row)?,
                *table.total_sy.get(row)?,
                *table.total_lp.get(row)?,
            ))
        }
        _ => None,
    }
}

/// Brings the three marks of `pools` in line with the state in `snapshot`, and returns how many pools
/// it changed.
///
/// A pool enters and leaves the liquid tier together with `active_pools`. The tier's minimum value
/// is not stored and cannot be checked again without prices, so a pool that stays active keeps the
/// tier it has.
pub(crate) fn settle_eligibility(
    snapshot: &mut PoolSnapshot,
    pools: impl IntoIterator<Item = PoolId>,
) -> usize {
    let mut changed = 0_usize;
    for pool in pools {
        let Some(locator) = snapshot.csr.locator(pool) else {
            continue;
        };
        let Ok(row) = usize::try_from(locator.row_index) else {
            continue;
        };
        let was_active = snapshot.bitmaps.active_pools.contains(pool.0);
        let is_active =
            is_funded(snapshot, pool, locator.protocol_tag, row).map_or(was_active, |is_funded| {
                is_funded
                    && locator.flags.contains(PoolFlags::VERIFIED_CODEHASH)
                    && !locator.flags.contains(PoolFlags::PAUSED)
            });
        if is_active == was_active && is_active == locator.flags.contains(PoolFlags::ACTIVE) {
            continue;
        }
        changed = changed.saturating_add(1);
        let bits = locator.flags.bits() & !PoolFlags::ACTIVE;
        let bitmaps = &mut snapshot.bitmaps;
        let bits = if is_active {
            bitmaps.active_pools.insert(pool.0);
            bitmaps.liquid_tier_pools.insert(pool.0);
            bits | PoolFlags::ACTIVE
        } else {
            bitmaps.active_pools.remove(pool.0);
            bitmaps.liquid_tier_pools.remove(pool.0);
            bits
        };
        if let Ok(index) = usize::try_from(pool.0)
            && let Some(locator) = snapshot.csr.pool_locator.get_mut(index)
        {
            locator.flags = PoolFlags::new(bits);
        }
    }
    if changed > 0 {
        snapshot.bump_state_revision();
    }
    changed
}

/// [`settle_eligibility`] for every pool, for a snapshot whose last change is not known.
pub(crate) fn settle_all_eligibility(snapshot: &mut PoolSnapshot) -> usize {
    let pools = 0..snapshot.csr.num_pools;
    settle_eligibility(snapshot, pools.map(PoolId))
}
