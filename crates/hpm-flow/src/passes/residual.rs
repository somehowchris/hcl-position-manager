//! Residual deficit and policy spend-bucket extraction (`RouteQuery` seam, design §5.4.5).
//!
//! Computes deterministic [`RouteQuery`] items (`RouteQueryKind::SpendBucket` and
//! `RouteQueryKind::CoverDeficit`) after netting available holder inventory, while cleanly
//! excluding:
//! - target-asset self-swaps (`asset_in == asset_out`), and
//! - sub-threshold dust amounts (`amount == 0 || amount < dust_threshold(asset)`).
//!
//! Zero `dyn`, zero `unsafe`, zero panics, and zero non-test clones.

#![deny(clippy::arithmetic_side_effects)]

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::BTreeMap;

use alloy_primitives::U256;
use hpm_domain::AssetId;
use hpm_execution_ir::model::{
    BucketId, HolderRef, IntentIndex, RouteQuery, RouteQueryId, RouteQueryKind,
};

use crate::dag::{FlowDagArena, FlowDirection, FlowNodePayload};
use crate::error::FlowGraphError;

/// Policy bucket supply requesting conversion into a target asset (`RouteQueryKind::SpendBucket`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BucketSupply {
    /// Owning holder and chain.
    pub holder: HolderRef,
    /// Policy bucket identifier.
    pub bucket: BucketId,
    /// Source asset held in the bucket.
    pub asset_in: AssetId,
    /// Raw amount of `asset_in` to spend.
    pub amount_in: U256,
    /// Target asset requested by the policy bucket.
    pub asset_out: AssetId,
    /// Originating intent index.
    pub demand: IntentIndex,
}

/// Token demand for an intent covered first from available holder inventory and then via
/// `RouteQueryKind::CoverDeficit` when a non-dust residual remains.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntentDemand {
    /// Owning holder and chain.
    pub holder: HolderRef,
    /// Originating intent index.
    pub demand: IntentIndex,
    /// Preferred funding asset used to buy `asset_out` if inventory falls short.
    pub funding_asset: AssetId,
    /// Target asset required by the intent.
    pub asset_out: AssetId,
    /// Gross amount of `asset_out` required.
    pub required_amount: U256,
}

/// Dust filtering policy applied during residual extraction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DustPolicy {
    /// Default minimum non-dust threshold (raw smallest units) when an asset has no explicit
    /// override. Amounts strictly below this threshold (or zero) are skipped.
    pub default_min_amount: U256,
    /// Per-asset minimum non-dust thresholds overriding `default_min_amount`.
    pub per_asset_min_amount: BTreeMap<AssetId, U256>,
}

impl DustPolicy {
    /// Constructs a dust policy with a uniform default threshold.
    #[must_use]
    pub const fn with_default(default_min_amount: U256) -> Self {
        Self {
            default_min_amount,
            per_asset_min_amount: BTreeMap::new(),
        }
    }

    /// Returns the minimum non-dust raw amount for `asset`.
    #[must_use]
    pub fn threshold(&self, asset: AssetId) -> U256 {
        self.per_asset_min_amount
            .get(&asset)
            .copied()
            .unwrap_or(self.default_min_amount)
    }

    /// Returns `true` iff `amount` is zero or strictly below `asset`'s dust threshold.
    #[must_use]
    pub fn is_dust(&self, asset: AssetId, amount: U256) -> bool {
        amount.is_zero() || amount < self.threshold(asset)
    }
}

/// Inputs for deterministic residual [`RouteQuery`] extraction.
#[derive(Clone, Copy, Debug)]
pub struct ResidualExtractInput<'a> {
    /// Available fungible holder balances `(HolderRef, AssetId) -> balance` (observed wallet
    /// inventory plus any already-enforced supply credits).
    pub available_inventory: &'a BTreeMap<(HolderRef, AssetId), U256>,
    /// Policy bucket conversions (`RouteQueryKind::SpendBucket`).
    pub bucket_supplies: &'a [BucketSupply],
    /// Intent asset demands (`RouteQueryKind::CoverDeficit` for uncovered residuals).
    pub intent_demands: &'a [IntentDemand],
    /// Dust exclusion thresholds.
    pub dust_policy: &'a DustPolicy,
}

/// Audit record of an excluded self-swap (`asset_in == asset_out`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SkippedSelfSwap {
    /// Owning holder.
    pub holder: HolderRef,
    /// Originating intent index.
    pub demand: IntentIndex,
    /// Identical input/output asset.
    pub asset: AssetId,
    /// Unswapped residual amount.
    pub amount: U256,
}

/// Audit record of an excluded sub-dust residual.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SkippedDustResidual {
    /// Owning holder.
    pub holder: HolderRef,
    /// Originating intent index.
    pub demand: IntentIndex,
    /// Asset whose residual fell below the dust threshold.
    pub asset: AssetId,
    /// Dust amount skipped.
    pub amount: U256,
}

/// Deterministic output of [`extract_residual_route_queries`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResidualExtractionReport {
    /// Deterministically ordered route queries with dense `RouteQueryId(0..n)` ids.
    pub queries: Vec<RouteQuery>,
    /// Remaining unconsumed holder inventory after netting demands against `available_inventory`.
    pub remaining_inventory: BTreeMap<(HolderRef, AssetId), U256>,
    /// Skipped same-asset self-swap candidates (bucket supplies or deficit funding matching target).
    pub skipped_self_swaps: Vec<SkippedSelfSwap>,
    /// Skipped zero/sub-dust amounts.
    pub skipped_dust: Vec<SkippedDustResidual>,
}

/// Extracts deterministic [`RouteQuery`] entries (`SpendBucket` and `CoverDeficit`), netting
/// available holder inventory first and excluding dust and target-asset self-swaps.
///
/// # Errors
///
/// Returns [`FlowGraphError::InvalidInput`] on chain mismatch between holder and assets, or
/// [`FlowGraphError::CapacityExceeded`] if query count exceeds `u32::MAX`.
pub fn extract_residual_route_queries(
    input: &ResidualExtractInput<'_>,
) -> Result<ResidualExtractionReport, FlowGraphError> {
    let remaining_inventory: BTreeMap<(HolderRef, AssetId), U256> = input
        .available_inventory
        .iter()
        .map(|(&key, &val)| (key, val))
        .collect();

    let sorted_demands: Cow<'_, [IntentDemand]> =
        if input.intent_demands.is_sorted_by_key(demand_sort_key) {
            Cow::Borrowed(input.intent_demands)
        } else {
            let mut owned = input.intent_demands.to_vec();
            owned.sort_unstable_by_key(demand_sort_key);
            Cow::Owned(owned)
        };

    extract_residual_route_queries_inner(
        remaining_inventory,
        input.bucket_supplies,
        &sorted_demands,
        input.dust_policy,
    )
}

fn extract_residual_route_queries_inner(
    mut remaining_inventory: BTreeMap<(HolderRef, AssetId), U256>,
    bucket_supplies: &[BucketSupply],
    sorted_demands: &[IntentDemand],
    dust_policy: &DustPolicy,
) -> Result<ResidualExtractionReport, FlowGraphError> {
    let mut skipped_self_swaps = Vec::new();
    let mut skipped_dust = Vec::new();
    let mut queries: Vec<RouteQuery> =
        Vec::with_capacity(bucket_supplies.len().saturating_add(sorted_demands.len()));

    collect_bucket_queries(
        bucket_supplies,
        dust_policy,
        &mut queries,
        &mut skipped_self_swaps,
        &mut skipped_dust,
    )?;

    // 2. Net already-sorted intent demands deterministically against holder inventory.
    for &demand in sorted_demands {
        validate_holder_asset_chain(demand.holder, demand.funding_asset, "demand funding_asset")?;
        validate_holder_asset_chain(demand.holder, demand.asset_out, "demand asset_out")?;

        let inv_entry = remaining_inventory
            .entry((demand.holder, demand.asset_out))
            .or_insert(U256::ZERO);
        let covered = (*inv_entry).min(demand.required_amount);
        *inv_entry = inv_entry.saturating_sub(covered);
        let deficit = demand.required_amount.saturating_sub(covered);

        if deficit.is_zero() {
            continue;
        }
        if dust_policy.is_dust(demand.asset_out, deficit) {
            skipped_dust.push(SkippedDustResidual {
                holder: demand.holder,
                demand: demand.demand,
                asset: demand.asset_out,
                amount: deficit,
            });
            continue;
        }
        if demand.funding_asset == demand.asset_out {
            skipped_self_swaps.push(SkippedSelfSwap {
                holder: demand.holder,
                demand: demand.demand,
                asset: demand.asset_out,
                amount: deficit,
            });
            continue;
        }
        queries.push(RouteQuery {
            id: RouteQueryId(0),
            holder: demand.holder,
            kind: RouteQueryKind::CoverDeficit {
                asset_in: demand.funding_asset,
                asset_out: demand.asset_out,
                amount_out: deficit,
            },
            demand: demand.demand,
        });
    }

    // 3. Deterministic total order and dense `RouteQueryId(0..n)` assignment in-place.
    if !queries.is_sorted_by(|a, b| cmp_route_query(a, b).is_le()) {
        queries.sort_unstable_by(cmp_route_query);
    }
    for (idx, query) in queries.iter_mut().enumerate() {
        let qid = u32::try_from(idx).map_err(|_| FlowGraphError::CapacityExceeded)?;
        query.id = RouteQueryId(qid);
    }

    Ok(ResidualExtractionReport {
        queries,
        remaining_inventory,
        skipped_self_swaps,
        skipped_dust,
    })
}

fn collect_bucket_queries(
    bucket_supplies: &[BucketSupply],
    dust_policy: &DustPolicy,
    queries: &mut Vec<RouteQuery>,
    skipped_self_swaps: &mut Vec<SkippedSelfSwap>,
    skipped_dust: &mut Vec<SkippedDustResidual>,
) -> Result<(), FlowGraphError> {
    for bucket in bucket_supplies {
        validate_holder_asset_chain(bucket.holder, bucket.asset_in, "bucket asset_in")?;
        validate_holder_asset_chain(bucket.holder, bucket.asset_out, "bucket asset_out")?;

        if bucket.asset_in == bucket.asset_out {
            skipped_self_swaps.push(SkippedSelfSwap {
                holder: bucket.holder,
                demand: bucket.demand,
                asset: bucket.asset_in,
                amount: bucket.amount_in,
            });
            continue;
        }
        if dust_policy.is_dust(bucket.asset_in, bucket.amount_in) {
            skipped_dust.push(SkippedDustResidual {
                holder: bucket.holder,
                demand: bucket.demand,
                asset: bucket.asset_in,
                amount: bucket.amount_in,
            });
            continue;
        }
        queries.push(RouteQuery {
            id: RouteQueryId(0),
            holder: bucket.holder,
            kind: RouteQueryKind::SpendBucket {
                bucket: bucket.bucket,
                asset_in: bucket.asset_in,
                amount_in: bucket.amount_in,
                asset_out: bucket.asset_out,
            },
            demand: bucket.demand,
        });
    }
    Ok(())
}

/// Convenience bridge extracting residual `CoverDeficit` queries directly from active
/// [`FlowNodePayload::TokenObligation`] vertices in a [`FlowDagArena`] (after Pass 2 netting).
///
/// Active `Supply` obligations add to available holder inventory, while active `Demand`
/// obligations generate `CoverDeficit` queries funded by `funding_assets[&holder]` (falling back
/// to `default_funding_asset` when on the same chain).
///
/// # Errors
///
/// Returns [`FlowGraphError`] on overflow, chain mismatch, or query capacity exhaustion.
pub fn extract_residual_queries_from_arena(
    arena: &FlowDagArena,
    observed_balances: &BTreeMap<(HolderRef, AssetId), U256>,
    funding_assets: &BTreeMap<HolderRef, AssetId>,
    dust_policy: &DustPolicy,
) -> Result<ResidualExtractionReport, FlowGraphError> {
    let mut available: BTreeMap<(HolderRef, AssetId), U256> =
        observed_balances.iter().map(|(&k, &v)| (k, v)).collect();

    let mut demands = Vec::new();
    for vertex in arena.vertices() {
        if !vertex.is_active() {
            continue;
        }
        let FlowNodePayload::TokenObligation {
            asset,
            direction,
            amount,
            ..
        } = vertex.payload
        else {
            continue;
        };
        if amount == 0 {
            continue;
        }
        let holder = HolderRef {
            chain: vertex.chain,
            holder: vertex.sender,
        };
        let qty = U256::from(amount);
        match direction {
            FlowDirection::Supply => {
                let entry = available.entry((holder, asset)).or_insert(U256::ZERO);
                *entry = entry.checked_add(qty).ok_or_else(|| {
                    FlowGraphError::InvalidInput(
                        "supply obligation balance sum overflowed U256".to_owned(),
                    )
                })?;
            }
            FlowDirection::Demand => {
                let Some(&funding_asset) = funding_assets.get(&holder) else {
                    continue;
                };
                demands.push(IntentDemand {
                    holder,
                    demand: IntentIndex(vertex.idx.0),
                    funding_asset,
                    asset_out: asset,
                    required_amount: qty,
                });
            }
        }
    }

    if !demands.is_sorted_by_key(demand_sort_key) {
        demands.sort_unstable_by_key(demand_sort_key);
    }

    extract_residual_route_queries_inner(available, &[], &demands, dust_policy)
}

fn validate_holder_asset_chain(
    holder: HolderRef,
    asset: AssetId,
    label: &'static str,
) -> Result<(), FlowGraphError> {
    if asset.chain != holder.chain {
        return Err(FlowGraphError::InvalidInput(format!(
            "{label} ({asset}) is on {}, holder is on {}",
            asset.chain, holder.chain
        )));
    }
    Ok(())
}

const fn demand_sort_key(demand: &IntentDemand) -> (HolderRef, u32, AssetId, AssetId) {
    (
        demand.holder,
        demand.demand.0,
        demand.asset_out,
        demand.funding_asset,
    )
}

fn cmp_route_query(a: &RouteQuery, b: &RouteQuery) -> Ordering {
    a.holder
        .cmp(&b.holder)
        .then_with(|| a.demand.0.cmp(&b.demand.0))
        .then_with(|| query_sort_key(a.kind).cmp(&query_sort_key(b.kind)))
}

const fn query_sort_key(kind: RouteQueryKind) -> (u8, AssetId, AssetId, U256) {
    match kind {
        RouteQueryKind::SpendBucket {
            asset_in,
            amount_in,
            asset_out,
            ..
        } => (0, asset_in, asset_out, amount_in),
        RouteQueryKind::CoverDeficit {
            asset_in,
            asset_out,
            amount_out,
        } => (1, asset_in, asset_out, amount_out),
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "unit tests combine ? propagation with assert_eq! diagnostics"
)]
mod tests {
    use super::*;
    use alloy_primitives::{Address, B256, address};
    use hpm_domain::Chain;

    const HOLDER: Address = address!("1111111111111111111111111111111111111111");
    const WETH: Address = address!("4200000000000000000000000000000000000006");
    const USDC: Address = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    const AERO: Address = address!("940181a94A35A4569E4529A3CDfB74e38FD98631");

    #[test]
    fn extracts_spend_bucket_and_cover_deficit_excluding_dust_and_self_swaps()
    -> Result<(), FlowGraphError> {
        let chain = Chain::Base;
        let holder = HolderRef {
            chain,
            holder: HOLDER,
        };
        let weth = AssetId::erc20(chain, WETH);
        let usdc = AssetId::erc20(chain, USDC);
        let aero = AssetId::erc20(chain, AERO);

        let mut inventory = BTreeMap::new();
        inventory.insert((holder, usdc), U256::from(400u64));

        let mut dust = DustPolicy::with_default(U256::from(10u64));
        dust.per_asset_min_amount.insert(aero, U256::from(50u64));

        let buckets = [
            // Valid SpendBucket: 500 AERO -> USDC
            BucketSupply {
                holder,
                bucket: BucketId(B256::repeat_byte(0x01)),
                asset_in: aero,
                amount_in: U256::from(500u64),
                asset_out: usdc,
                demand: IntentIndex(0),
            },
            // Dust SpendBucket: 25 AERO < 50 threshold -> excluded!
            BucketSupply {
                holder,
                bucket: BucketId(B256::repeat_byte(0x02)),
                asset_in: aero,
                amount_in: U256::from(25u64),
                asset_out: usdc,
                demand: IntentIndex(1),
            },
            // Self-swap SpendBucket: USDC -> USDC -> excluded!
            BucketSupply {
                holder,
                bucket: BucketId(B256::repeat_byte(0x03)),
                asset_in: usdc,
                amount_in: U256::from(100u64),
                asset_out: usdc,
                demand: IntentIndex(2),
            },
        ];

        let demands = [
            // Needs 1000 USDC; 400 covered from inventory -> 600 USDC CoverDeficit funded by WETH
            IntentDemand {
                holder,
                demand: IntentIndex(3),
                funding_asset: weth,
                asset_out: usdc,
                required_amount: U256::from(1_000u64),
            },
            // Needs 5 WETH; 5 < 10 default dust -> excluded!
            IntentDemand {
                holder,
                demand: IntentIndex(4),
                funding_asset: usdc,
                asset_out: weth,
                required_amount: U256::from(5u64),
            },
            // Needs 100 WETH funded by WETH -> self-swap excluded!
            IntentDemand {
                holder,
                demand: IntentIndex(5),
                funding_asset: weth,
                asset_out: weth,
                required_amount: U256::from(100u64),
            },
        ];

        let report = extract_residual_route_queries(&ResidualExtractInput {
            available_inventory: &inventory,
            bucket_supplies: &buckets,
            intent_demands: &demands,
            dust_policy: &dust,
        })?;

        assert_eq!(report.queries.len(), 2);
        assert_eq!(report.queries.first().map(|q| q.id), Some(RouteQueryId(0)));
        assert_eq!(
            report.queries.first().map(|q| q.kind),
            Some(RouteQueryKind::SpendBucket {
                bucket: BucketId(B256::repeat_byte(0x01)),
                asset_in: aero,
                amount_in: U256::from(500u64),
                asset_out: usdc,
            })
        );
        assert_eq!(report.queries.get(1).map(|q| q.id), Some(RouteQueryId(1)));
        assert_eq!(
            report.queries.get(1).map(|q| q.kind),
            Some(RouteQueryKind::CoverDeficit {
                asset_in: weth,
                asset_out: usdc,
                amount_out: U256::from(600u64),
            })
        );
        assert_eq!(report.skipped_self_swaps.len(), 2);
        assert_eq!(report.skipped_dust.len(), 2);
        assert_eq!(
            report.remaining_inventory.get(&(holder, usdc)),
            Some(&U256::ZERO)
        );
        Ok(())
    }

    #[test]
    fn cross_chain_asset_mismatch_fails_closed() {
        let holder = HolderRef {
            chain: Chain::Base,
            holder: HOLDER,
        };
        let dust = DustPolicy::default();
        let inventory = BTreeMap::new();
        let bad_bucket = [BucketSupply {
            holder,
            bucket: BucketId(B256::repeat_byte(0xaa)),
            asset_in: AssetId::erc20(Chain::EthereumMainnet, WETH),
            amount_in: U256::from(100u64),
            asset_out: AssetId::erc20(Chain::Base, USDC),
            demand: IntentIndex(0),
        }];
        let err = extract_residual_route_queries(&ResidualExtractInput {
            available_inventory: &inventory,
            bucket_supplies: &bad_bucket,
            intent_demands: &[],
            dust_policy: &dust,
        })
        .err();
        assert!(matches!(err, Some(FlowGraphError::InvalidInput(_))));
    }

    fn reference_collect_buckets(
        input: &ResidualExtractInput<'_>,
        raw_queries: &mut Vec<(HolderRef, IntentIndex, RouteQueryKind)>,
        skipped_self_swaps: &mut Vec<SkippedSelfSwap>,
        skipped_dust: &mut Vec<SkippedDustResidual>,
    ) -> Result<(), FlowGraphError> {
        for bucket in input.bucket_supplies {
            validate_holder_asset_chain(bucket.holder, bucket.asset_in, "bucket asset_in")?;
            validate_holder_asset_chain(bucket.holder, bucket.asset_out, "bucket asset_out")?;
            if bucket.asset_in == bucket.asset_out {
                skipped_self_swaps.push(SkippedSelfSwap {
                    holder: bucket.holder,
                    demand: bucket.demand,
                    asset: bucket.asset_in,
                    amount: bucket.amount_in,
                });
                continue;
            }
            if input.dust_policy.is_dust(bucket.asset_in, bucket.amount_in) {
                skipped_dust.push(SkippedDustResidual {
                    holder: bucket.holder,
                    demand: bucket.demand,
                    asset: bucket.asset_in,
                    amount: bucket.amount_in,
                });
                continue;
            }
            raw_queries.push((
                bucket.holder,
                bucket.demand,
                RouteQueryKind::SpendBucket {
                    bucket: bucket.bucket,
                    asset_in: bucket.asset_in,
                    amount_in: bucket.amount_in,
                    asset_out: bucket.asset_out,
                },
            ));
        }
        Ok(())
    }

    fn reference_extract(
        input: &ResidualExtractInput<'_>,
    ) -> Result<ResidualExtractionReport, FlowGraphError> {
        let mut remaining_inventory: BTreeMap<(HolderRef, AssetId), U256> = BTreeMap::new();
        for (&key, &val) in input.available_inventory {
            remaining_inventory.insert(key, val);
        }
        let mut skipped_self_swaps = Vec::new();
        let mut skipped_dust = Vec::new();
        let mut raw_queries: Vec<(HolderRef, IntentIndex, RouteQueryKind)> = Vec::new();
        reference_collect_buckets(
            input,
            &mut raw_queries,
            &mut skipped_self_swaps,
            &mut skipped_dust,
        )?;
        let mut sorted_demands: Vec<IntentDemand> = input.intent_demands.to_vec();
        sorted_demands
            .sort_unstable_by_key(|d| (d.holder, d.demand.0, d.asset_out, d.funding_asset));
        for demand in sorted_demands {
            validate_holder_asset_chain(
                demand.holder,
                demand.funding_asset,
                "demand funding_asset",
            )?;
            validate_holder_asset_chain(demand.holder, demand.asset_out, "demand asset_out")?;
            let inv_entry = remaining_inventory
                .entry((demand.holder, demand.asset_out))
                .or_insert(U256::ZERO);
            let covered = (*inv_entry).min(demand.required_amount);
            *inv_entry = inv_entry.saturating_sub(covered);
            let deficit = demand.required_amount.saturating_sub(covered);
            if deficit.is_zero() {
                continue;
            }
            if input.dust_policy.is_dust(demand.asset_out, deficit) {
                skipped_dust.push(SkippedDustResidual {
                    holder: demand.holder,
                    demand: demand.demand,
                    asset: demand.asset_out,
                    amount: deficit,
                });
                continue;
            }
            if demand.funding_asset == demand.asset_out {
                skipped_self_swaps.push(SkippedSelfSwap {
                    holder: demand.holder,
                    demand: demand.demand,
                    asset: demand.asset_out,
                    amount: deficit,
                });
                continue;
            }
            raw_queries.push((
                demand.holder,
                demand.demand,
                RouteQueryKind::CoverDeficit {
                    asset_in: demand.funding_asset,
                    asset_out: demand.asset_out,
                    amount_out: deficit,
                },
            ));
        }
        raw_queries.sort_unstable_by_key(|(holder, demand, kind)| {
            let (tag, asset_in, asset_out, amount) = query_sort_key(*kind);
            (*holder, demand.0, tag, asset_in, asset_out, amount)
        });
        let mut queries = Vec::with_capacity(raw_queries.len());
        for (idx, (holder, demand, kind)) in raw_queries.into_iter().enumerate() {
            let qid = u32::try_from(idx).map_err(|_| FlowGraphError::CapacityExceeded)?;
            queries.push(RouteQuery {
                id: RouteQueryId(qid),
                holder,
                kind,
                demand,
            });
        }
        Ok(ResidualExtractionReport {
            queries,
            remaining_inventory,
            skipped_self_swaps,
            skipped_dust,
        })
    }

    #[test]
    fn empty_and_dust_threshold_boundaries_match_reference() -> Result<(), FlowGraphError> {
        let holder = HolderRef {
            chain: Chain::Base,
            holder: HOLDER,
        };
        let weth = AssetId::erc20(Chain::Base, WETH);
        let usdc = AssetId::erc20(Chain::Base, USDC);
        let empty_inv = BTreeMap::new();
        let mut dust = DustPolicy::with_default(U256::from(10_u64));
        dust.per_asset_min_amount.insert(usdc, U256::from(25_u64));

        // Empty inputs
        let empty = extract_residual_route_queries(&ResidualExtractInput {
            available_inventory: &empty_inv,
            bucket_supplies: &[],
            intent_demands: &[],
            dust_policy: &dust,
        })?;
        assert_eq!(empty, ResidualExtractionReport::default());

        // Exact threshold boundaries: 0 (zero), 24 (dust), 25 (kept), 9 (default dust), 10 (kept)
        let demands = [
            IntentDemand {
                holder,
                demand: IntentIndex(0),
                funding_asset: weth,
                asset_out: usdc,
                required_amount: U256::ZERO,
            },
            IntentDemand {
                holder,
                demand: IntentIndex(1),
                funding_asset: weth,
                asset_out: usdc,
                required_amount: U256::from(24_u64),
            },
            IntentDemand {
                holder,
                demand: IntentIndex(2),
                funding_asset: weth,
                asset_out: usdc,
                required_amount: U256::from(25_u64),
            },
            IntentDemand {
                holder,
                demand: IntentIndex(3),
                funding_asset: usdc,
                asset_out: weth,
                required_amount: U256::from(9_u64),
            },
            IntentDemand {
                holder,
                demand: IntentIndex(4),
                funding_asset: usdc,
                asset_out: weth,
                required_amount: U256::from(10_u64),
            },
        ];
        let input = ResidualExtractInput {
            available_inventory: &empty_inv,
            bucket_supplies: &[],
            intent_demands: &demands,
            dust_policy: &dust,
        };
        let actual = extract_residual_route_queries(&input)?;
        let expected = reference_extract(&input)?;
        assert_eq!(actual, expected);
        assert_eq!(actual.queries.len(), 2);
        assert_eq!(actual.skipped_dust.len(), 2);
        Ok(())
    }

    #[test]
    fn sorted_unsorted_and_duplicate_holder_demands_match_reference() -> Result<(), FlowGraphError>
    {
        use alloy_primitives::keccak256;

        let holder_a = HolderRef {
            chain: Chain::Base,
            holder: HOLDER,
        };
        let holder_b = HolderRef {
            chain: Chain::Base,
            holder: address!("2222222222222222222222222222222222222222"),
        };
        let weth = AssetId::erc20(Chain::Base, WETH);
        let usdc = AssetId::erc20(Chain::Base, USDC);
        let aero = AssetId::erc20(Chain::Base, AERO);

        let mut inventory = BTreeMap::new();
        inventory.insert((holder_a, usdc), U256::from(5_000_u64));
        inventory.insert((holder_b, weth), U256::from(2_500_u64));
        let dust = DustPolicy::with_default(U256::from(5_u64));

        // 2,000-demand stress + duplicate-holder netting across two holders & buckets.
        let mut sorted_demands = Vec::with_capacity(2_000);
        for idx in 0_u32..2_000_u32 {
            let holder = if idx < 1_000 { holder_a } else { holder_b };
            let (funding_asset, asset_out) = match idx.checked_rem(3) {
                Some(0) => (weth, usdc),
                Some(1) => (usdc, weth),
                _ => (aero, usdc),
            };
            sorted_demands.push(IntentDemand {
                holder,
                demand: IntentIndex(idx),
                funding_asset,
                asset_out,
                required_amount: U256::from(u64::from(idx.saturating_add(1)).saturating_mul(7)),
            });
        }
        sorted_demands.sort_unstable_by_key(demand_sort_key);
        let mut unsorted_demands = sorted_demands.clone();
        unsorted_demands.reverse();

        let buckets = [
            BucketSupply {
                holder: holder_b,
                bucket: BucketId(B256::repeat_byte(0x02)),
                asset_in: aero,
                amount_in: U256::from(777_u64),
                asset_out: usdc,
                demand: IntentIndex(500),
            },
            BucketSupply {
                holder: holder_a,
                bucket: BucketId(B256::repeat_byte(0x01)),
                asset_in: aero,
                amount_in: U256::from(333_u64),
                asset_out: weth,
                demand: IntentIndex(10),
            },
        ];

        let sorted_in = ResidualExtractInput {
            available_inventory: &inventory,
            bucket_supplies: &buckets,
            intent_demands: &sorted_demands,
            dust_policy: &dust,
        };
        let unsorted_in = ResidualExtractInput {
            available_inventory: &inventory,
            bucket_supplies: &buckets,
            intent_demands: &unsorted_demands,
            dust_policy: &dust,
        };

        let actual_sorted = extract_residual_route_queries(&sorted_in)?;
        let actual_unsorted = extract_residual_route_queries(&unsorted_in)?;
        let expected = reference_extract(&sorted_in)?;

        assert_eq!(actual_sorted, expected);
        assert_eq!(actual_unsorted, expected);
        let actual_digest = serde_json::to_vec(&actual_sorted.queries)
            .ok()
            .map(keccak256);
        let expected_digest = serde_json::to_vec(&expected.queries).ok().map(keccak256);
        assert!(actual_digest.is_some());
        assert_eq!(actual_digest, expected_digest);
        Ok(())
    }

    fn make_obligation_vertex(
        sender: Address,
        asset: AssetId,
        direction: FlowDirection,
        amount: u128,
        state: hpm_domain::NodeStateDto,
    ) -> crate::dag::FlowVertex {
        use crate::dag::{
            CheckpointSensitivity, EntitlementClass, FlowVertex, MakinaLockStatus,
            PreAsyncSafetyFlags,
        };
        use hpm_domain::{Availability, BatchId, ExecutionTarget, FlowNodeKind, GraphIdx, Stage};
        use smallvec::smallvec;

        FlowVertex {
            idx: GraphIdx(0),
            label: "obligation".to_owned(),
            kind: FlowNodeKind::ConvexSwap,
            chain: Chain::Base,
            position_id: None,
            pool_id: None,
            target: ExecutionTarget::Weiroll,
            sender,
            executor: HOLDER,
            wave: 0,
            batch_id: None,
            bundle_id: None,
            produced_boundary: None,
            required_boundaries: smallvec![],
            stage: Stage::Transaction,
            availability: Availability::InTx(BatchId(0)),
            state,
            custody: None,
            resources: smallvec![],
            entitlements: smallvec![],
            token_in: smallvec![],
            token_out: smallvec![],
            min_amount_out: None,
            makina_lock: MakinaLockStatus::Unlocked,
            pre_async_safety: PreAsyncSafetyFlags::new(0),
            payload: FlowNodePayload::TokenObligation {
                asset,
                direction,
                amount,
                min_child_output: 0,
                entitlement: EntitlementClass::FungibleWallet,
                checkpoint: CheckpointSensitivity::Insensitive,
            },
            source_span: None,
        }
    }

    #[test]
    fn arena_roundtrip_nets_supply_ignores_inactive_and_matches_direct_extract()
    -> Result<(), FlowGraphError> {
        use hpm_domain::NodeStateDto;

        let holder_a = HolderRef {
            chain: Chain::Base,
            holder: HOLDER,
        };
        let holder_b = HolderRef {
            chain: Chain::Base,
            holder: address!("2222222222222222222222222222222222222222"),
        };
        let weth = AssetId::erc20(Chain::Base, WETH);
        let usdc = AssetId::erc20(Chain::Base, USDC);

        let mut arena = FlowDagArena::new();
        // Deliberately push holder_b before holder_a so arena demands are unsorted.
        arena.push_vertex(make_obligation_vertex(
            holder_b.holder,
            usdc,
            FlowDirection::Demand,
            500,
            NodeStateDto::Ready,
        ))?;
        arena.push_vertex(make_obligation_vertex(
            holder_a.holder,
            usdc,
            FlowDirection::Supply,
            300,
            NodeStateDto::Ready,
        ))?;
        arena.push_vertex(make_obligation_vertex(
            holder_a.holder,
            usdc,
            FlowDirection::Demand,
            1_000,
            NodeStateDto::Ready,
        ))?;
        // Inactive + zero-amount vertices must be ignored.
        arena.push_vertex(make_obligation_vertex(
            holder_a.holder,
            usdc,
            FlowDirection::Demand,
            9_999,
            NodeStateDto::OptimizedAway,
        ))?;
        arena.push_vertex(make_obligation_vertex(
            holder_a.holder,
            usdc,
            FlowDirection::Demand,
            0,
            NodeStateDto::Ready,
        ))?;

        let observed = BTreeMap::from([((holder_a, usdc), U256::from(200_u64))]);
        let funding = BTreeMap::from([(holder_a, weth), (holder_b, weth)]);
        let dust = DustPolicy::with_default(U256::from(10_u64));

        let arena_report = extract_residual_queries_from_arena(&arena, &observed, &funding, &dust)?;

        // Expected direct equivalent: holder_a has 200 observed + 300 supply = 500 -> 500 deficit;
        // holder_b has 0 -> 500 deficit.
        let expected_inv = BTreeMap::from([((holder_a, usdc), U256::from(500_u64))]);
        let expected_demands = [
            IntentDemand {
                holder: holder_b,
                demand: IntentIndex(0),
                funding_asset: weth,
                asset_out: usdc,
                required_amount: U256::from(500_u64),
            },
            IntentDemand {
                holder: holder_a,
                demand: IntentIndex(2),
                funding_asset: weth,
                asset_out: usdc,
                required_amount: U256::from(1_000_u64),
            },
        ];
        let direct_report = extract_residual_route_queries(&ResidualExtractInput {
            available_inventory: &expected_inv,
            bucket_supplies: &[],
            intent_demands: &expected_demands,
            dust_policy: &dust,
        })?;

        assert_eq!(arena_report, direct_report);
        assert_eq!(arena_report.queries.len(), 2);
        Ok(())
    }
}
