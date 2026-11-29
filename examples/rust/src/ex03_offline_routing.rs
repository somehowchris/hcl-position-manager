//! SDK Example 03: Offline RPC-free pool snapshots, `CoW` netting, and `ConvexRouter` setup.

// #region offline_routing
use hpm_kernel::net_opposing_flows;
use hpm_pool_state::PoolGraphCsr;
use hpm_routing::ConvexRouter;

/// Demonstrates HPM's strictly RPC-free routing boundary: intra-portfolio `CoW` netting via
/// `hpm-kernel` paired with an offline `PoolGraphCsr` and reusable `ConvexRouter` scratchpad.
///
/// # Errors
///
/// Returns an error string if invariant assertions fail.
pub fn verify_offline_pool_routing_setup() -> Result<u128, String> {
    // Stage 0 CoW netting cancels opposing same-custody flows at zero AMM fee.
    let cow = net_opposing_flows(120_000_000, 45_000_000);
    if cow.netted != 45_000_000 || cow.remaining_supply != 75_000_000 {
        return Err(String::from("unexpected CoW netting split"));
    }

    // Offline CSR graph + reusable bumpalo scratchpad (zero RPC/network dependencies).
    let csr =
        PoolGraphCsr::build(0, &[], Vec::new()).map_err(|e| format!("CSR build failed: {e}"))?;
    let _router = ConvexRouter::with_scratchpad_bytes(64 * 1024);

    if csr.num_pools != 0 {
        return Err(String::from("expected empty demo CSR"));
    }
    Ok(cow.remaining_supply)
}
// #endregion offline_routing
