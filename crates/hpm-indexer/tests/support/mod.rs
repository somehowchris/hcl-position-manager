#![allow(
    clippy::redundant_pub_crate,
    reason = "fixture support is local to each integration test binary"
)]

use alloy_primitives::U256;
use alloy_sol_types::{SolCall, SolValue};
use hpm_protocols::abi::erc4626;

pub(super) fn vault_previews(
    asset_decimals: u8,
    share_decimals: u8,
    [entry, exit]: [u16; 2],
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let scale = U256::from(10_000u16);
    let keep = |amount: U256, fee| (amount * U256::from(10_000 - fee)) / scale;
    [100u16, 1_000]
        .into_iter()
        .flat_map(|size| {
            let assets = U256::from(size) * U256::from(10u8).pow(U256::from(asset_decimals));
            let shares = U256::from(size) * U256::from(10u8).pow(U256::from(share_decimals));
            [
                (
                    erc4626::convertToSharesCall { assets }.abi_encode(),
                    shares.abi_encode(),
                ),
                (
                    erc4626::previewDepositCall { assets }.abi_encode(),
                    keep(shares, entry).abi_encode(),
                ),
                (
                    erc4626::convertToAssetsCall { shares }.abi_encode(),
                    assets.abi_encode(),
                ),
                (
                    erc4626::previewRedeemCall { shares }.abi_encode(),
                    keep(assets, exit).abi_encode(),
                ),
            ]
        })
        .collect()
}
