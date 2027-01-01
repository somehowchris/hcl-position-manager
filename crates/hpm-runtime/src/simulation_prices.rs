//! Oracle prices for a simulation, which can go on without them.

use std::collections::BTreeMap;

use alloy_primitives::U256;
use hpm_domain::{AssetId, Known};
use hpm_indexer::history::fetch_optional_block_pricing;
use hpm_registry::ContractRegistry;
use hpm_rpc::{ErpcClient, SnapshotHeader};
use hpm_sim::AssetBasePrice;

/// Prices at the pinned block of a simulation, see [`fetch_simulation_prices`].
#[derive(Clone, Debug, Default)]
pub struct SimulationPrices {
    /// Price per asset. An asset without an oracle price is absent.
    pub by_asset: BTreeMap<AssetId, AssetBasePrice>,
    /// `true` if the read got no usable answer in time. `by_asset` is then empty, which does not
    /// say that the assets have no oracle.
    pub unanswered: bool,
}

/// Reads the `AaveV3Oracle` prices at `header`, for at most
/// [`hpm_indexer::history::SIMULATION_PRICING_TIMEOUT`].
pub async fn fetch_simulation_prices(
    client: &ErpcClient,
    registry: &ContractRegistry,
    header: SnapshotHeader,
    base_currency: AssetId,
    base_decimals: u8,
) -> SimulationPrices {
    let Some(report) =
        fetch_optional_block_pricing(client, registry, header, base_currency, base_decimals).await
    else {
        return SimulationPrices {
            by_asset: BTreeMap::new(),
            unanswered: true,
        };
    };
    let wad = U256::from(1_000_000_000_000_000_000_u128);
    let price = |decimals: u8, price_base_e18: U256| {
        let unit = U256::from(10_u64).checked_pow(U256::from(decimals))?;
        let den = unit.checked_mul(wad)?;
        (!den.is_zero() && !price_base_e18.is_zero()).then_some(AssetBasePrice {
            num: price_base_e18,
            den,
        })
    };
    let mut by_asset = BTreeMap::new();
    for (&(block, token), known) in &report.table.by_block_and_token {
        if block == header.block_number
            && let Known::Known(quote) = known
            && let Some(price) = price(quote.decimals, quote.price_base_e18)
        {
            let _ = by_asset.insert(AssetId::erc20(header.chain, token), price);
        }
    }
    if let Some(Known::Known(native)) = report.table.native_by_block.get(&header.block_number)
        && let Some(price) = price(native.decimals, native.price_base_e18)
    {
        let _ = by_asset.insert(AssetId::native(header.chain), price);
    }
    SimulationPrices {
        by_asset,
        unanswered: false,
    }
}
