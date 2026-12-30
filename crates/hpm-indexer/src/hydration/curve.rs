//! Pinned Curve metapool links and LP token accounting.

#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-private hydration module shared with discovery and delta sync"
)]

use super::{
    Address, BTreeMap, Cow, CurveStableFlavor, ErpcClient, HYDRATION_MULTICALL_CONCURRENCY,
    HydratedPoolData, IndexerError, PassOneFailure, SnapshotHeader, SolCall, TokenTables, U256,
    curve_ng_ext, erc20_abi, mc_allow, native,
};

pub(crate) struct CurveMetadata {
    pub(crate) base_pool: Address,
    pub(crate) base_virtual_price: U256,
    pub(crate) lp_total_supply: Option<U256>,
    underlying_coins: Option<Vec<Address>>,
}

#[expect(
    clippy::too_many_lines,
    reason = "batches registry metadata and validates each metapool row"
)]
pub(crate) async fn read_curve_metadata(
    client: &ErpcClient,
    header: &SnapshotHeader,
    pools: impl IntoIterator<Item = (Address, Option<Address>)>,
) -> Result<BTreeMap<Address, CurveMetadata>, IndexerError> {
    let pools: BTreeMap<_, _> = pools.into_iter().collect();
    if pools.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut call_specs = Vec::with_capacity(pools.len());
    let mut calls = Vec::with_capacity(pools.len().saturating_mul(7));
    for (&pool, &registry) in &pools {
        let start = calls.len();
        calls.extend([
            mc_allow(pool, curve_ng_ext::base_poolCall {}.abi_encode()),
            // Fold pool-as-LP `totalSupply()` into Round 1 so plain StableSwap-NG pools
            // (and any pool where `lp_token == pool`) need zero Round-2 RPCs.
            mc_allow(pool, erc20_abi::totalSupplyCall {}.abi_encode()),
            mc_allow(pool, curve_ng_ext::base_virtual_priceCall {}.abi_encode()),
            mc_allow(pool, curve_ng_ext::base_cache_updatedCall {}.abi_encode()),
        ]);
        if let Some(reg) = registry {
            calls.extend([
                mc_allow(reg, curve_ng_ext::get_base_poolCall { pool }.abi_encode()),
                mc_allow(
                    reg,
                    curve_ng_ext::get_underlying_coinsCall { pool }.abi_encode(),
                ),
                mc_allow(reg, curve_ng_ext::get_lp_tokenCall { pool }.abi_encode()),
            ]);
        }
        call_specs.push((pool, registry, start..calls.len()));
    }
    let head = client
        .multicall3_pinned_concurrent(header, &calls, HYDRATION_MULTICALL_CONCURRENCY)
        .await?;
    let mut meta = BTreeMap::new();
    let mut finalized = Vec::with_capacity(call_specs.len());
    let mut round2_calls = Vec::new();
    for (pool, registry, range) in call_specs {
        let Some(results) = head.get(range) else {
            continue;
        };
        let native_base =
            native::read::<curve_ng_ext::base_poolCall>(results, 0, "Curve.base_pool")
                .ok()
                .filter(|base| !base.is_zero());
        let pool_total_supply =
            native::read::<erc20_abi::totalSupplyCall>(results, 1, "Curve LP totalSupply").ok();
        let cached_vp = native::read::<curve_ng_ext::base_virtual_priceCall>(
            results,
            2,
            "Curve.base_virtual_price",
        )
        .ok();
        let cached_at = native::read::<curve_ng_ext::base_cache_updatedCall>(
            results,
            3,
            "Curve.base_cache_updated",
        )
        .ok()
        .and_then(|value| u64::try_from(value).ok());
        let (registry_base, mut underlying_coins, lp_token) = if registry.is_some() {
            let registry_base = native::read::<curve_ng_ext::get_base_poolCall>(
                results,
                4,
                "CurveRegistry.get_base_pool",
            )
            .ok()
            .filter(|base| !base.is_zero());
            let underlying_coins = results
                .get(5)
                .filter(|result| result.succeeded)
                .and_then(|result| crate::pool_discovery::decode_curve_coins(&result.return_data))
                .map(|coins| {
                    coins
                        .into_iter()
                        .map(hpm_pool_state::AddressBytes::to_address)
                        .collect::<Vec<_>>()
                });
            let lp_token = native::read::<curve_ng_ext::get_lp_tokenCall>(
                results,
                6,
                "CurveRegistry.get_lp_token",
            )
            .ok()
            .filter(|token| !token.is_zero())
            .unwrap_or(pool);
            (registry_base, underlying_coins, lp_token)
        } else {
            (None, None, pool)
        };
        if native_base
            .zip(registry_base)
            .is_some_and(|(native, registry)| native != registry)
        {
            continue;
        }
        let base_pool = native_base.or(registry_base).unwrap_or_default();
        // A metapool caches the price together with its timestamp or not at all. With only one of
        // them, the cached price cannot be told from the live one.
        if !base_pool.is_zero() && cached_vp.is_some() != cached_at.is_some() {
            continue;
        }
        let cached_vp = cached_vp.unwrap_or_default();
        // Legacy cached prices apply for 10 minutes. NG metapools use the base pool's live VP.
        let cache_current =
            cached_at.is_some_and(|ts| ts <= header.timestamp && header.timestamp - ts <= 600);
        let lp_supply_idx = if lp_token == pool {
            None
        } else {
            let idx = round2_calls.len();
            round2_calls.push(mc_allow(
                lp_token,
                erc20_abi::totalSupplyCall {}.abi_encode(),
            ));
            Some(idx)
        };
        let vp_idx = if !base_pool.is_zero() && (!cache_current || cached_vp.is_zero()) {
            let idx = round2_calls.len();
            round2_calls.push(mc_allow(
                base_pool,
                curve_ng_ext::get_virtual_priceCall {}.abi_encode(),
            ));
            Some(idx)
        } else {
            None
        };
        let index_start = round2_calls.len();
        if let (Some(reg), Some(coins)) = (registry, underlying_coins.as_ref())
            && !base_pool.is_zero()
            && let Some((&from, rest)) = coins.split_first()
        {
            for &to in rest {
                round2_calls.push(mc_allow(
                    reg,
                    curve_ng_ext::get_coin_indicesCall { pool, from, to }.abi_encode(),
                ));
            }
        } else if !base_pool.is_zero() {
            underlying_coins = None;
        }
        finalized.push((
            pool,
            base_pool,
            pool_total_supply,
            lp_supply_idx,
            cached_vp,
            cache_current,
            vp_idx,
            underlying_coins,
            index_start..round2_calls.len(),
        ));
    }
    let state = if round2_calls.is_empty() {
        Vec::new()
    } else {
        client
            .multicall3_pinned_concurrent(header, &round2_calls, HYDRATION_MULTICALL_CONCURRENCY)
            .await?
    };
    for (
        pool,
        base_pool,
        pool_total_supply,
        lp_supply_idx,
        cached_vp,
        cache_current,
        vp_idx,
        mut underlying_coins,
        indices,
    ) in finalized
    {
        let lp_total_supply = lp_supply_idx.map_or(pool_total_supply, |idx| {
            native::read::<erc20_abi::totalSupplyCall>(&state, idx, "Curve LP totalSupply").ok()
        });
        let base_virtual_price = if base_pool.is_zero() {
            U256::ZERO
        } else if cache_current && !cached_vp.is_zero() {
            cached_vp
        } else if let Some(idx) = vp_idx {
            native::read::<curve_ng_ext::get_virtual_priceCall>(
                &state,
                idx,
                "Curve base pool get_virtual_price",
            )
            .unwrap_or_default()
        } else {
            U256::ZERO
        };
        if !indices.is_empty()
            && !indices.enumerate().all(|(index, result)| {
                native::read::<curve_ng_ext::get_coin_indicesCall>(
                    &state,
                    result,
                    "CurveRegistry.get_coin_indices",
                )
                .is_ok_and(|value| {
                    value.underlying && value.i == 0 && usize::try_from(value.j) == Ok(index + 1)
                })
            })
        {
            underlying_coins = None;
        }
        meta.insert(
            pool,
            CurveMetadata {
                base_pool,
                base_virtual_price,
                lp_total_supply,
                underlying_coins,
            },
        );
    }
    Ok(meta)
}

pub(super) fn apply_curve_metadata(
    data: &mut HydratedPoolData,
    meta: &CurveMetadata,
    tables: TokenTables<'_>,
) -> Result<(), PassOneFailure> {
    let HydratedPoolData::CurveNg {
        tokens,
        stored_rates,
        flavor,
        base_pool,
        base_virtual_price,
        lp_total_supply,
        underlying_tokens,
        ..
    } = data
    else {
        return Ok(());
    };
    *lp_total_supply = meta.lp_total_supply.unwrap_or_default();
    if meta.base_pool.is_zero() {
        if *flavor == CurveStableFlavor::V1Plain
            && meta.underlying_coins.as_ref().is_some_and(|coins| {
                coins.len() == tokens.len()
                    && coins
                        .iter()
                        .zip(tokens.iter())
                        .any(|(coin, id)| tables.map.get(coin) != Some(id))
            })
        {
            return Err(
                Cow::Borrowed("Curve v1 lending pool requires native accrual-rate replay").into(),
            );
        }
        return Ok(());
    }
    if tokens.len() != 2 || meta.base_virtual_price.is_zero() {
        return Err(Cow::Borrowed("unavailable Curve metapool base state").into());
    }
    *base_pool = meta.base_pool;
    *base_virtual_price = meta.base_virtual_price;
    // Curve replay applies base_virtual_price to the trailing LP rate separately.
    // Strip the virtual price from NG's already-adjusted stored_rates. Legacy
    // hydration has already supplied decimal-only normalization.
    if *flavor == CurveStableFlavor::StableNg {
        let base_rate = stored_rates
            .get_mut(1)
            .ok_or(Cow::Borrowed("Curve MetaPool is missing a base LP rate"))?;
        *base_rate = base_rate
            .checked_mul(U256::from(super::WAD_FEE_DENOMINATOR))
            .and_then(|value| value.checked_div(meta.base_virtual_price))
            .filter(|rate| !rate.is_zero())
            .ok_or(Cow::Borrowed("Curve MetaPool LP rate normalization failed"))?;
    }
    *flavor = CurveStableFlavor::MetaPool;
    if let Some(coins) = &meta.underlying_coins
        && coins.len() > 2
        && let Some(ids) = coins
            .iter()
            .map(|coin| tables.map.get(coin).copied())
            .collect::<Option<Vec<_>>>()
        && ids.first() == tokens.first()
    {
        *underlying_tokens = Some(ids);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpm_pool_state::TokenId;

    #[test]
    fn metapool_persists_lp_supply_and_nominal_lp_rate() {
        let wad = U256::from(1_000_000_000_000_000_000u64);
        let vp = wad * U256::from(2);
        let [
            meta_coin,
            underlying_one,
            underlying_two,
            base_pool,
            metapool,
        ] = [1, 2, 3, 4, 5].map(Address::repeat_byte);
        let map = super::super::HashMap::from([
            (meta_coin, TokenId(0)),
            (underlying_one, TokenId(1)),
            (underlying_two, TokenId(2)),
        ]);
        let tables = TokenTables {
            map: &map,
            metas: &[],
        };
        for (flavor, rate) in [
            (CurveStableFlavor::StableNg, vp),
            (CurveStableFlavor::V1Plain, wad),
        ] {
            let mut data = HydratedPoolData::CurveNg {
                address: metapool,
                tokens: vec![TokenId(0), TokenId(3)],
                balances: vec![wad, wad],
                stored_rates: vec![wad, rate],
                flavor,
                legacy: flavor == CurveStableFlavor::V1Plain,
                base_pool: Address::ZERO,
                lp_total_supply: U256::ZERO,
                base_virtual_price: U256::ZERO,
                underlying_tokens: None,
                a_precision: 100,
                initial_a: 100,
                future_a: 100,
                initial_a_time: 0,
                future_a_time: 0,
                fee: 4_000_000,
                offpeg_fee_multiplier: 0,
                admin_fee: 5_000_000_000,
                tvl_e18: 0,
            };
            apply_curve_metadata(
                &mut data,
                &CurveMetadata {
                    base_pool,
                    base_virtual_price: vp,
                    lp_total_supply: Some(wad),
                    underlying_coins: Some(vec![meta_coin, underlying_one, underlying_two]),
                },
                tables,
            )
            .unwrap();
            assert!(matches!(data, HydratedPoolData::CurveNg {
                flavor: CurveStableFlavor::MetaPool, base_pool: linked, base_virtual_price,
                lp_total_supply, stored_rates, underlying_tokens: Some(ids), ..
            } if linked == base_pool && base_virtual_price == vp && lp_total_supply == wad
                && stored_rates == [wad; 2] && ids == [TokenId(0), TokenId(1), TokenId(2)]));
        }
    }
}
