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
    let mut call_specs = Vec::new();
    let mut calls = Vec::new();
    for (&pool, &registry) in &pools {
        let registry = registry.unwrap_or(pool);
        call_specs.push(pool);
        calls.extend([
            mc_allow(pool, curve_ng_ext::base_poolCall {}.abi_encode()),
            mc_allow(
                registry,
                curve_ng_ext::get_base_poolCall { pool }.abi_encode(),
            ),
            mc_allow(
                registry,
                curve_ng_ext::get_underlying_coinsCall { pool }.abi_encode(),
            ),
            mc_allow(
                registry,
                curve_ng_ext::get_lp_tokenCall { pool }.abi_encode(),
            ),
            mc_allow(pool, curve_ng_ext::base_virtual_priceCall {}.abi_encode()),
            mc_allow(pool, curve_ng_ext::base_cache_updatedCall {}.abi_encode()),
        ]);
    }
    let head = client
        .multicall3_pinned_concurrent(header, &calls, HYDRATION_MULTICALL_CONCURRENCY)
        .await?;
    let mut meta = BTreeMap::new();
    let mut finalized = Vec::new();
    let mut calls = Vec::new();
    for (pool, results) in call_specs.into_iter().zip(head.as_chunks::<6>().0.iter()) {
        let registry = pools.get(&pool).copied().flatten();
        let native_base =
            native::read::<curve_ng_ext::base_poolCall>(results, 0, "Curve.base_pool")
                .ok()
                .filter(|base| !base.is_zero());
        let registry_base = native::read::<curve_ng_ext::get_base_poolCall>(
            results,
            1,
            "CurveRegistry.get_base_pool",
        )
        .ok()
        .filter(|base| !base.is_zero());
        if native_base
            .zip(registry_base)
            .is_some_and(|(native, registry)| native != registry)
        {
            continue;
        }
        let base_pool = native_base.or(registry_base).unwrap_or_default();
        let mut underlying_coins = results
            .get(2)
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
            3,
            "CurveRegistry.get_lp_token",
        )
        .ok()
        .filter(|token| !token.is_zero())
        .unwrap_or(pool);
        let cached_vp = native::read::<curve_ng_ext::base_virtual_priceCall>(
            results,
            4,
            "Curve.base_virtual_price",
        )
        .unwrap_or_default();
        let cached_at = native::read::<curve_ng_ext::base_cache_updatedCall>(
            results,
            5,
            "Curve.base_cache_updated",
        )
        .ok()
        .and_then(|value| u64::try_from(value).ok());
        // Legacy cached prices apply for 10 minutes. NG metapools use the base pool's live VP.
        let cache_current =
            cached_at.is_some_and(|ts| ts <= header.timestamp && header.timestamp - ts <= 600);
        let start = calls.len();
        calls.push(mc_allow(
            lp_token,
            erc20_abi::totalSupplyCall {}.abi_encode(),
        ));
        if !base_pool.is_zero() {
            calls.push(mc_allow(
                base_pool,
                curve_ng_ext::get_virtual_priceCall {}.abi_encode(),
            ));
        }
        let index_start = calls.len();
        if let (Some(registry), Some(coins)) = (registry, underlying_coins.as_ref())
            && !base_pool.is_zero()
            && let Some((&from, rest)) = coins.split_first()
        {
            for &to in rest {
                calls.push(mc_allow(
                    registry,
                    curve_ng_ext::get_coin_indicesCall { pool, from, to }.abi_encode(),
                ));
            }
        } else if !base_pool.is_zero() {
            underlying_coins = None;
        }
        finalized.push((
            pool,
            base_pool,
            cached_vp,
            cache_current,
            underlying_coins,
            start,
            index_start..calls.len(),
        ));
    }
    let state = client
        .multicall3_pinned_concurrent(header, &calls, HYDRATION_MULTICALL_CONCURRENCY)
        .await?;
    for (pool, base_pool, cached_vp, cache_current, mut underlying_coins, start, indices) in
        finalized
    {
        let lp_total_supply =
            native::read::<erc20_abi::totalSupplyCall>(&state, start, "Curve LP totalSupply").ok();
        let base_virtual_price = if base_pool.is_zero() {
            U256::ZERO
        } else if cache_current && !cached_vp.is_zero() {
            cached_vp
        } else {
            native::read::<curve_ng_ext::get_virtual_priceCall>(
                &state,
                start + 1,
                "Curve base pool get_virtual_price",
            )
            .unwrap_or_default()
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
