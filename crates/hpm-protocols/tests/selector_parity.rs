//! Byte-for-byte selector and event `topic0` parity verification against the 80 SHA-256-verified
//! JSON ABIs in `contracts/abis/` loaded through `hpm_registry::ContractRegistry`.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use alloy_json_abi::JsonAbi;
use alloy_primitives::B256;
use alloy_sol_types::{SolCall, SolEvent};
use hpm_domain::{Chain, ProtocolId};
use hpm_protocols::abi::{
    aave_v3, aave_v4, beefy_clm, beefy_v7, erc20, erc721, erc4626, makina, makina_sm, moonwell,
    multicall3, pendle, solidly_cl, solidly_v2, spectra, tier2, uniswap_v2, uniswap_v3, uniswap_v4,
    weth,
};
use hpm_protocols::{ALL_PROTOCOLS, ProtocolAdapter, resolve_manifest_contracts};
use hpm_registry::{ContractRegistry, ManifestFile};

#[expect(
    clippy::unwrap_used,
    reason = "integration test registry fixture loader"
)]
fn load_registry() -> Arc<ContractRegistry> {
    static REGISTRY: OnceLock<Arc<ContractRegistry>> = OnceLock::new();
    Arc::clone(REGISTRY.get_or_init(|| {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let contracts_dir = manifest_dir
            .parent()
            .and_then(|p| p.parent())
            .unwrap()
            .join("contracts");
        let manifest_json = fs::read_to_string(contracts_dir.join("manifest.json")).unwrap();
        let manifest = ManifestFile::from_json_str(&manifest_json).unwrap();
        let mut abis = BTreeMap::new();
        for path in manifest
            .standards
            .iter()
            .map(|s| s.abi_path.as_str())
            .chain(manifest.contracts.iter().map(|c| c.abi_path.as_str()))
        {
            if !abis.contains_key(path) {
                let raw = fs::read_to_string(contracts_dir.join(path)).unwrap();
                abis.insert(path.to_owned(), raw);
            }
        }
        Arc::new(ContractRegistry::from_in_memory_lazy(&manifest_json, abis).unwrap())
    }))
}

fn assert_fn_selector(registry: &ContractRegistry, abi_path: &str, selector: [u8; 4], name: &str) {
    assert!(
        registry.abi_ref(abi_path).is_some(),
        "ABI missing in registry: {abi_path}"
    );
    let found = registry
        .abi_ref(abi_path)
        .is_some_and(|(_, abi): (_, &JsonAbi)| {
            abi.functions()
                .any(|f| f.selector().as_slice() == selector.as_slice())
        });
    assert!(
        found,
        "selector 0x{} for `{name}` not found in verified ABI `{abi_path}`",
        hex_selector(selector)
    );
}

fn assert_event_topic0(registry: &ContractRegistry, abi_path: &str, topic0: B256, name: &str) {
    assert!(
        registry.abi_ref(abi_path).is_some(),
        "ABI missing in registry: {abi_path}"
    );
    let found = registry
        .abi_ref(abi_path)
        .is_some_and(|(_, abi): (_, &JsonAbi)| abi.events().any(|e| e.selector() == topic0));
    assert!(
        found,
        "event topic0 {topic0} for `{name}` not found in verified ABI `{abi_path}`"
    );
}

fn hex_selector(sel: [u8; 4]) -> String {
    format!("{:02x}{:02x}{:02x}{:02x}", sel[0], sel[1], sel[2], sel[3])
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exhaustive verified ABI selector parity table"
)]
fn standards_and_weth_selectors_match_verified_abis() {
    let reg = load_registry();

    assert_fn_selector(
        &reg,
        "erc20",
        erc20::balanceOfCall::SELECTOR,
        "ERC20.balanceOf",
    );
    assert_fn_selector(
        &reg,
        "erc20",
        erc20::totalSupplyCall::SELECTOR,
        "ERC20.totalSupply",
    );
    assert_fn_selector(&reg, "erc20", erc20::approveCall::SELECTOR, "ERC20.approve");
    assert_fn_selector(
        &reg,
        "erc20",
        erc20::transferCall::SELECTOR,
        "ERC20.transfer",
    );
    assert_fn_selector(
        &reg,
        "erc20",
        erc20::allowanceCall::SELECTOR,
        "ERC20.allowance",
    );
    assert_event_topic0(
        &reg,
        "erc20",
        erc20::Transfer::SIGNATURE_HASH,
        "ERC20.Transfer",
    );

    assert_fn_selector(
        &reg,
        "erc4626",
        erc4626::assetCall::SELECTOR,
        "ERC4626.asset",
    );
    assert_fn_selector(
        &reg,
        "erc4626",
        erc4626::totalAssetsCall::SELECTOR,
        "ERC4626.totalAssets",
    );
    assert_fn_selector(
        &reg,
        "erc4626",
        erc4626::convertToSharesCall::SELECTOR,
        "ERC4626.convertToShares",
    );
    assert_fn_selector(
        &reg,
        "erc4626",
        erc4626::convertToAssetsCall::SELECTOR,
        "ERC4626.convertToAssets",
    );
    assert_fn_selector(
        &reg,
        "erc4626",
        erc4626::depositCall::SELECTOR,
        "ERC4626.deposit",
    );
    assert_fn_selector(
        &reg,
        "erc4626",
        erc4626::withdrawCall::SELECTOR,
        "ERC4626.withdraw",
    );
    assert_fn_selector(
        &reg,
        "erc4626",
        erc4626::redeemCall::SELECTOR,
        "ERC4626.redeem",
    );
    assert_event_topic0(
        &reg,
        "erc4626",
        erc4626::Deposit::SIGNATURE_HASH,
        "ERC4626.Deposit",
    );
    assert_event_topic0(
        &reg,
        "erc4626",
        erc4626::Withdraw::SIGNATURE_HASH,
        "ERC4626.Withdraw",
    );

    assert_fn_selector(
        &reg,
        "erc721",
        erc721::balanceOfCall::SELECTOR,
        "ERC721.balanceOf",
    );
    assert_fn_selector(
        &reg,
        "erc721",
        erc721::ownerOfCall::SELECTOR,
        "ERC721.ownerOf",
    );
    assert_event_topic0(
        &reg,
        "erc721",
        erc721::Transfer::SIGNATURE_HASH,
        "ERC721.Transfer",
    );

    assert_fn_selector(
        &reg,
        "abis/standards/Multicall3.json",
        multicall3::aggregate3Call::SELECTOR,
        "Multicall3.aggregate3",
    );
    assert_eq!(
        multicall3::aggregate3Call::SELECTOR,
        [0x82, 0xad, 0x56, 0xcb]
    );

    assert_fn_selector(
        &reg,
        "abis/weth/WETH9.json",
        weth::depositCall::SELECTOR,
        "WETH9.deposit",
    );
    assert_fn_selector(
        &reg,
        "abis/weth/WETH9.json",
        weth::withdrawCall::SELECTOR,
        "WETH9.withdraw",
    );
    assert_event_topic0(
        &reg,
        "abis/weth/WETH9.json",
        weth::Deposit::SIGNATURE_HASH,
        "WETH9.Deposit",
    );
    assert_event_topic0(
        &reg,
        "abis/weth/WETH9.json",
        weth::Withdrawal::SIGNATURE_HASH,
        "WETH9.Withdrawal",
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exhaustive Aerodrome and Velodrome selector parity table"
)]
fn aerodrome_and_velodrome_selectors_match_verified_abis() {
    let reg = load_registry();

    for router_abi in ["abis/aerodrome/Router.json", "abis/velodrome/Router.json"] {
        assert_fn_selector(
            &reg,
            router_abi,
            solidly_v2::addLiquidityCall::SELECTOR,
            "Router.addLiquidity",
        );
        assert_fn_selector(
            &reg,
            router_abi,
            solidly_v2::removeLiquidityCall::SELECTOR,
            "Router.removeLiquidity",
        );
        assert_fn_selector(
            &reg,
            router_abi,
            solidly_v2::swapExactTokensForTokensCall::SELECTOR,
            "Router.swapExactTokensForTokens",
        );
    }

    assert_fn_selector(
        &reg,
        "abis/aerodrome/Pool.json",
        solidly_v2::getReservesCall::SELECTOR,
        "Pool.getReserves",
    );
    assert_fn_selector(
        &reg,
        "abis/aerodrome/Pool.json",
        solidly_v2::getAmountOutCall::SELECTOR,
        "Pool.getAmountOut",
    );
    assert_fn_selector(
        &reg,
        "abis/aerodrome/Pool.json",
        solidly_v2::claimFeesCall::SELECTOR,
        "Pool.claimFees",
    );
    assert_event_topic0(
        &reg,
        "abis/aerodrome/Pool.json",
        solidly_v2::Sync::SIGNATURE_HASH,
        "Pool.Sync",
    );
    assert_event_topic0(
        &reg,
        "abis/aerodrome/Pool.json",
        solidly_v2::Swap::SIGNATURE_HASH,
        "Pool.Swap",
    );

    assert_fn_selector(
        &reg,
        "abis/aerodrome/FactoryRegistry.json",
        solidly_v2::poolFactoriesCall::SELECTOR,
        "FactoryRegistry.poolFactories",
    );
    assert_fn_selector(
        &reg,
        "abis/aerodrome/PoolFactory.json",
        solidly_v2::getPoolCall::SELECTOR,
        "PoolFactory.getPool",
    );
    assert_event_topic0(
        &reg,
        "abis/aerodrome/PoolFactory.json",
        solidly_v2::PoolCreated::SIGNATURE_HASH,
        "PoolFactory.PoolCreated",
    );
    assert_fn_selector(
        &reg,
        "abis/aerodrome/Voter.json",
        solidly_v2::gaugesCall::SELECTOR,
        "Voter.gauges",
    );

    assert_fn_selector(
        &reg,
        "abis/aerodrome/Gauge.json",
        solidly_v2::depositCall::SELECTOR,
        "Gauge.deposit",
    );
    assert_fn_selector(
        &reg,
        "abis/aerodrome/Gauge.json",
        solidly_v2::withdrawCall::SELECTOR,
        "Gauge.withdraw",
    );
    assert_fn_selector(
        &reg,
        "abis/aerodrome/Gauge.json",
        solidly_v2::getRewardCall::SELECTOR,
        "Gauge.getReward",
    );
    assert_fn_selector(
        &reg,
        "abis/aerodrome/Gauge.json",
        solidly_v2::earnedCall::SELECTOR,
        "Gauge.earned",
    );
    assert_event_topic0(
        &reg,
        "abis/aerodrome/Gauge.json",
        solidly_v2::Deposit::SIGNATURE_HASH,
        "Gauge.Deposit",
    );

    for nfpm_abi in [
        "abis/aerodrome/CLNonfungiblePositionManager.json",
        "abis/velodrome/CLNonfungiblePositionManager.json",
    ] {
        assert_fn_selector(
            &reg,
            nfpm_abi,
            solidly_cl::mintCall::SELECTOR,
            "CLNFPM.mint",
        );
        assert_fn_selector(
            &reg,
            nfpm_abi,
            solidly_cl::decreaseLiquidityCall::SELECTOR,
            "CLNFPM.decreaseLiquidity",
        );
        assert_fn_selector(
            &reg,
            nfpm_abi,
            solidly_cl::collectCall::SELECTOR,
            "CLNFPM.collect",
        );
        assert_fn_selector(
            &reg,
            nfpm_abi,
            solidly_cl::burnCall::SELECTOR,
            "CLNFPM.burn",
        );
        assert_fn_selector(
            &reg,
            nfpm_abi,
            solidly_cl::positionsCall::SELECTOR,
            "CLNFPM.positions",
        );
    }
    assert_fn_selector(
        &reg,
        "abis/aerodrome/CLSwapRouter.json",
        solidly_cl::exactInputSingleCall::SELECTOR,
        "CLSwapRouter.exactInputSingle",
    );
    assert_event_topic0(
        &reg,
        "abis/aerodrome/CLFactory.json",
        solidly_cl::PoolCreated::SIGNATURE_HASH,
        "CLFactory.PoolCreated",
    );
    // Slipstream exactInputSingle (int24 tickSpacing + deadline) MUST differ from UniV3 SwapRouter02 (uint24 fee, no deadline).
    assert_ne!(
        solidly_cl::exactInputSingleCall::SELECTOR,
        uniswap_v3::exactInputSingleCall::SELECTOR
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exhaustive Aave, Moonwell, Beefy, Pendle, Spectra, and Makina selector parity table"
)]
fn aave_moonwell_beefy_pendle_spectra_makina_selectors_match_verified_abis() {
    let reg = load_registry();

    // Aave v2 / v3 / v4
    assert_fn_selector(
        &reg,
        "abis/aave/AaveV2LendingPool.json",
        aave_v3::depositCall::SELECTOR,
        "AaveV2.deposit",
    );
    assert_fn_selector(
        &reg,
        "abis/aave/AaveV2LendingPool.json",
        aave_v3::withdrawCall::SELECTOR,
        "AaveV2.withdraw",
    );
    assert_fn_selector(
        &reg,
        "abis/aave/AaveV2LendingPool.json",
        aave_v3::borrowCall::SELECTOR,
        "AaveV2.borrow",
    );
    assert_fn_selector(
        &reg,
        "abis/aave/AaveV2LendingPool.json",
        aave_v3::repayCall::SELECTOR,
        "AaveV2.repay",
    );
    assert_fn_selector(
        &reg,
        "abis/aave/AaveV2LendingPool.json",
        aave_v3::getUserAccountDataCall::SELECTOR,
        "AaveV2.getUserAccountData",
    );

    assert_fn_selector(
        &reg,
        "abis/aave/AaveV3Pool.json",
        aave_v3::supplyCall::SELECTOR,
        "AaveV3.supply",
    );
    assert_fn_selector(
        &reg,
        "abis/aave/AaveV3Pool.json",
        aave_v3::withdrawCall::SELECTOR,
        "AaveV3.withdraw",
    );
    assert_fn_selector(
        &reg,
        "abis/aave/AaveV3Pool.json",
        aave_v3::borrowCall::SELECTOR,
        "AaveV3.borrow",
    );
    assert_fn_selector(
        &reg,
        "abis/aave/AaveV3Pool.json",
        aave_v3::repayCall::SELECTOR,
        "AaveV3.repay",
    );
    assert_fn_selector(
        &reg,
        "abis/aave/AaveV3Pool.json",
        aave_v3::getUserAccountDataCall::SELECTOR,
        "AaveV3.getUserAccountData",
    );
    assert_fn_selector(
        &reg,
        "abis/aave/AaveV3PoolDataProvider.json",
        aave_v3::getUserReserveDataCall::SELECTOR,
        "AaveV3DataProvider.getUserReserveData",
    );
    assert_event_topic0(
        &reg,
        "abis/aave/AaveV3Pool.json",
        aave_v3::Supply::SIGNATURE_HASH,
        "AaveV3.Supply",
    );
    assert_event_topic0(
        &reg,
        "abis/aave/AaveV3Pool.json",
        aave_v3::Borrow::SIGNATURE_HASH,
        "AaveV3.Borrow",
    );

    assert_fn_selector(
        &reg,
        "abis/aave/AaveV4Spoke.json",
        aave_v4::supplyCall::SELECTOR,
        "AaveV4Spoke.supply",
    );
    assert_fn_selector(
        &reg,
        "abis/aave/AaveV4Spoke.json",
        aave_v4::withdrawCall::SELECTOR,
        "AaveV4Spoke.withdraw",
    );
    assert_fn_selector(
        &reg,
        "abis/aave/AaveV4Spoke.json",
        aave_v4::borrowCall::SELECTOR,
        "AaveV4Spoke.borrow",
    );
    assert_fn_selector(
        &reg,
        "abis/aave/AaveV4Spoke.json",
        aave_v4::repayCall::SELECTOR,
        "AaveV4Spoke.repay",
    );
    assert_fn_selector(
        &reg,
        "abis/aave/AaveV4Spoke.json",
        aave_v4::getUserAccountDataCall::SELECTOR,
        "AaveV4Spoke.getUserAccountData",
    );
    assert_fn_selector(
        &reg,
        "abis/aave/AaveV4Spoke.json",
        aave_v4::getUserPositionCall::SELECTOR,
        "AaveV4Spoke.getUserPosition",
    );
    assert_fn_selector(
        &reg,
        "abis/aave/AaveV4Hub.json",
        aave_v4::getAssetLiquidityCall::SELECTOR,
        "AaveV4Hub.getAssetLiquidity",
    );
    assert_fn_selector(
        &reg,
        "abis/aave/AaveV4Hub.json",
        aave_v4::getSpokeDrawnSharesCall::SELECTOR,
        "AaveV4Hub.getSpokeDrawnShares",
    );
    assert_event_topic0(
        &reg,
        "abis/aave/AaveV4Spoke.json",
        aave_v4::Supply::SIGNATURE_HASH,
        "AaveV4Spoke.Supply",
    );

    // Moonwell
    assert_fn_selector(
        &reg,
        "abis/moonwell/Comptroller.json",
        moonwell::enterMarketsCall::SELECTOR,
        "Comptroller.enterMarkets",
    );
    assert_fn_selector(
        &reg,
        "abis/moonwell/Comptroller.json",
        moonwell::getAccountLiquidityCall::SELECTOR,
        "Comptroller.getAccountLiquidity",
    );
    assert_fn_selector(
        &reg,
        "abis/moonwell/Comptroller.json",
        moonwell::claimRewardCall::SELECTOR,
        "Comptroller.claimReward",
    );
    assert_fn_selector(
        &reg,
        "abis/moonwell/MErc20Delegator.json",
        moonwell::mintCall::SELECTOR,
        "MErc20.mint",
    );
    assert_fn_selector(
        &reg,
        "abis/moonwell/MErc20Delegator.json",
        moonwell::redeemCall::SELECTOR,
        "MErc20.redeem",
    );
    assert_fn_selector(
        &reg,
        "abis/moonwell/MErc20Delegator.json",
        moonwell::redeemUnderlyingCall::SELECTOR,
        "MErc20.redeemUnderlying",
    );
    assert_fn_selector(
        &reg,
        "abis/moonwell/MErc20Delegator.json",
        moonwell::borrowCall::SELECTOR,
        "MErc20.borrow",
    );
    assert_fn_selector(
        &reg,
        "abis/moonwell/MErc20Delegator.json",
        moonwell::repayBorrowCall::SELECTOR,
        "MErc20.repayBorrow",
    );
    assert_fn_selector(
        &reg,
        "abis/moonwell/MErc20Delegator.json",
        moonwell::exchangeRateStoredCall::SELECTOR,
        "MErc20.exchangeRateStored",
    );
    assert_fn_selector(
        &reg,
        "abis/moonwell/MultiRewardDistributor.json",
        moonwell::getOutstandingRewardsForUserCall::SELECTOR,
        "MRD.getOutstandingRewardsForUser",
    );

    // Beefy V7 & CLM
    assert_fn_selector(
        &reg,
        "abis/beefy/BeefyVaultV7.json",
        beefy_v7::depositCall::SELECTOR,
        "BeefyV7.deposit",
    );
    assert_fn_selector(
        &reg,
        "abis/beefy/BeefyVaultV7.json",
        beefy_v7::withdrawCall::SELECTOR,
        "BeefyV7.withdraw",
    );
    assert_fn_selector(
        &reg,
        "abis/beefy/BeefyVaultV7.json",
        beefy_v7::getPricePerFullShareCall::SELECTOR,
        "BeefyV7.getPricePerFullShare",
    );
    assert_fn_selector(
        &reg,
        "abis/beefy/BeefyVaultConcLiq.json",
        beefy_clm::depositCall::SELECTOR,
        "BeefyCLM.deposit",
    );
    assert_fn_selector(
        &reg,
        "abis/beefy/BeefyVaultConcLiq.json",
        beefy_clm::withdrawCall::SELECTOR,
        "BeefyCLM.withdraw",
    );
    assert_fn_selector(
        &reg,
        "abis/beefy/BeefyVaultConcLiq.json",
        beefy_clm::previewDepositCall::SELECTOR,
        "BeefyCLM.previewDeposit",
    );
    assert_fn_selector(
        &reg,
        "abis/beefy/BeefyVaultConcLiq.json",
        beefy_clm::previewWithdrawCall::SELECTOR,
        "BeefyCLM.previewWithdraw",
    );

    // Pendle v4
    assert_fn_selector(
        &reg,
        "abis/pendle/PendleRouterV4.json",
        pendle::swapExactSyForPtSimpleCall::SELECTOR,
        "Pendle.swapExactSyForPtSimple",
    );
    assert_fn_selector(
        &reg,
        "abis/pendle/PendleRouterV4.json",
        pendle::addLiquidityDualSyAndPtCall::SELECTOR,
        "Pendle.addLiquidityDualSyAndPt",
    );
    assert_fn_selector(
        &reg,
        "abis/pendle/PendleRouterV4.json",
        pendle::removeLiquidityDualSyAndPtCall::SELECTOR,
        "Pendle.removeLiquidityDualSyAndPt",
    );
    assert_fn_selector(
        &reg,
        "abis/pendle/PendleRouterV4.json",
        pendle::mintPyFromSyCall::SELECTOR,
        "Pendle.mintPyFromSy",
    );
    assert_fn_selector(
        &reg,
        "abis/pendle/PendleRouterV4.json",
        pendle::redeemPyToSyCall::SELECTOR,
        "Pendle.redeemPyToSy",
    );
    assert_fn_selector(
        &reg,
        "abis/pendle/PendleRouterV4.json",
        pendle::redeemDueInterestAndRewardsCall::SELECTOR,
        "Pendle.redeemDueInterestAndRewards",
    );
    assert_fn_selector(
        &reg,
        "abis/pendle/PendleMarketV3.json",
        pendle::readStateCall::SELECTOR,
        "PendleMarket.readState",
    );
    assert_fn_selector(
        &reg,
        "abis/pendle/PendleMarketV3.json",
        pendle::readTokensCall::SELECTOR,
        "PendleMarket.readTokens",
    );
    assert_fn_selector(
        &reg,
        "abis/pendle/PendleMarketV3.json",
        pendle::expiryCall::SELECTOR,
        "PendleMarket.expiry",
    );
    assert_event_topic0(
        &reg,
        "abis/pendle/PendleMarketFactoryV3.json",
        pendle::CreateNewMarket::SIGNATURE_HASH,
        "PendleFactory.CreateNewMarket",
    );

    // Spectra v2
    assert_fn_selector(
        &reg,
        "abis/spectra/SpectraPrincipalToken.json",
        spectra::depositIBTCall::SELECTOR,
        "SpectraPT.depositIBT",
    );
    assert_fn_selector(
        &reg,
        "abis/spectra/SpectraPrincipalToken.json",
        spectra::depositCall::SELECTOR,
        "SpectraPT.deposit",
    );
    assert_fn_selector(
        &reg,
        "abis/spectra/SpectraPrincipalToken.json",
        spectra::redeemCall::SELECTOR,
        "SpectraPT.redeem",
    );
    assert_fn_selector(
        &reg,
        "abis/spectra/SpectraPrincipalToken.json",
        spectra::redeemForIBTCall::SELECTOR,
        "SpectraPT.redeemForIBT",
    );
    assert_fn_selector(
        &reg,
        "abis/spectra/SpectraPrincipalToken.json",
        spectra::claimYieldCall::SELECTOR,
        "SpectraPT.claimYield",
    );
    assert_fn_selector(
        &reg,
        "abis/spectra/SpectraPrincipalToken.json",
        spectra::maturityCall::SELECTOR,
        "SpectraPT.maturity",
    );
    assert_fn_selector(
        &reg,
        "abis/spectra/SpectraPrincipalToken.json",
        spectra::getIBTRateCall::SELECTOR,
        "SpectraPT.getIBTRate",
    );
    assert_fn_selector(
        &reg,
        "abis/spectra/SpectraRegistry.json",
        spectra::pTCountCall::SELECTOR,
        "SpectraRegistry.pTCount",
    );

    // Makina
    assert_fn_selector(
        &reg,
        "abis/makina/Machine.json",
        makina::depositCall::SELECTOR,
        "Machine.deposit",
    );
    assert_fn_selector(
        &reg,
        "abis/makina/Machine.json",
        makina::redeemCall::SELECTOR,
        "Machine.redeem",
    );
    assert_fn_selector(
        &reg,
        "abis/makina/Machine.json",
        makina::convertToAssetsCall::SELECTOR,
        "Machine.convertToAssets",
    );
    assert_fn_selector(
        &reg,
        "abis/makina/Machine.json",
        makina::convertToSharesCall::SELECTOR,
        "Machine.convertToShares",
    );
    assert_fn_selector(
        &reg,
        "abis/makina/Machine.json",
        makina::lastTotalAumCall::SELECTOR,
        "Machine.lastTotalAum",
    );
    assert_fn_selector(
        &reg,
        "abis/makina/Depositor.json",
        makina::depositCall::SELECTOR,
        "Depositor.deposit",
    );
    assert_fn_selector(
        &reg,
        "abis/makina/Redeemer.json",
        makina::requestRedeemCall::SELECTOR,
        "Redeemer.requestRedeem",
    );
    assert_fn_selector(
        &reg,
        "abis/makina/Redeemer.json",
        makina::claimAssetsCall::SELECTOR,
        "Redeemer.claimAssets",
    );
    assert_fn_selector(
        &reg,
        "abis/makina/SecurityModule.json",
        makina_sm::lockCall::SELECTOR,
        "SecurityModule.lock",
    );
    assert_fn_selector(
        &reg,
        "abis/makina/SecurityModule.json",
        makina_sm::startCooldownCall::SELECTOR,
        "SecurityModule.startCooldown",
    );
    assert_fn_selector(
        &reg,
        "abis/makina/SecurityModule.json",
        makina_sm::redeemCall::SELECTOR,
        "SecurityModule.redeem",
    );
    assert_fn_selector(
        &reg,
        "abis/makina/Caliber.json",
        makina::getNetAumCall::SELECTOR,
        "Caliber.getNetAum",
    );
    assert_fn_selector(
        &reg,
        "abis/makina/Caliber.json",
        makina::allowedInstrRootCall::SELECTOR,
        "Caliber.allowedInstrRoot",
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exhaustive Uniswap v2/v3/v4 and Tier-2 selector parity table"
)]
fn uniswap_v2_v3_v4_and_tier2_selectors_match_verified_abis() {
    let reg = load_registry();

    assert_fn_selector(
        &reg,
        "abis/uniswap/UniswapV2Router02.json",
        uniswap_v2::swapExactTokensForTokensCall::SELECTOR,
        "UniV2.swapExactTokensForTokens",
    );
    assert_fn_selector(
        &reg,
        "abis/uniswap/UniswapV2Router02.json",
        uniswap_v2::addLiquidityCall::SELECTOR,
        "UniV2.addLiquidity",
    );
    assert_fn_selector(
        &reg,
        "abis/uniswap/UniswapV2Pair.json",
        uniswap_v2::getReservesCall::SELECTOR,
        "UniV2Pair.getReserves",
    );
    assert_event_topic0(
        &reg,
        "abis/uniswap/UniswapV2Factory.json",
        uniswap_v2::PairCreated::SIGNATURE_HASH,
        "UniV2Factory.PairCreated",
    );

    assert_fn_selector(
        &reg,
        "abis/uniswap/UniswapV3SwapRouter02.json",
        uniswap_v3::exactInputSingleCall::SELECTOR,
        "UniV3.exactInputSingle",
    );
    assert_fn_selector(
        &reg,
        "abis/uniswap/UniswapV3NFPM.json",
        uniswap_v3::mintCall::SELECTOR,
        "UniV3NFPM.mint",
    );
    assert_fn_selector(
        &reg,
        "abis/uniswap/UniswapV3NFPM.json",
        uniswap_v3::positionsCall::SELECTOR,
        "UniV3NFPM.positions",
    );
    assert_fn_selector(
        &reg,
        "abis/uniswap/UniswapV3Pool.json",
        uniswap_v3::slot0Call::SELECTOR,
        "UniV3Pool.slot0",
    );
    assert_event_topic0(
        &reg,
        "abis/uniswap/UniswapV3Factory.json",
        uniswap_v3::PoolCreated::SIGNATURE_HASH,
        "UniV3Factory.PoolCreated",
    );

    assert_fn_selector(
        &reg,
        "abis/uniswap/UniswapV4PoolManager.json",
        uniswap_v4::swapCall::SELECTOR,
        "UniV4.swap",
    );
    assert_fn_selector(
        &reg,
        "abis/uniswap/UniswapV4PoolManager.json",
        uniswap_v4::extsloadCall::SELECTOR,
        "UniV4.extsload",
    );
    assert_fn_selector(
        &reg,
        "abis/uniswap/UniswapV4StateView.json",
        uniswap_v4::getSlot0Call::SELECTOR,
        "UniV4StateView.getSlot0",
    );
    assert_fn_selector(
        &reg,
        "abis/uniswap/UniswapV4StateView.json",
        uniswap_v4::getLiquidityCall::SELECTOR,
        "UniV4StateView.getLiquidity",
    );
    assert_fn_selector(
        &reg,
        "abis/uniswap/UniswapV4StateView.json",
        uniswap_v4::getTickBitmapCall::SELECTOR,
        "UniV4StateView.getTickBitmap",
    );
    assert_fn_selector(
        &reg,
        "abis/uniswap/UniswapV4StateView.json",
        uniswap_v4::getTickInfoCall::SELECTOR,
        "UniV4StateView.getTickInfo",
    );
    assert_fn_selector(
        &reg,
        "abis/uniswap/UniswapV4PositionManager.json",
        uniswap_v4::getPoolAndPositionInfoCall::SELECTOR,
        "UniV4PosMgr.getPoolAndPositionInfo",
    );
    assert_fn_selector(
        &reg,
        "abis/uniswap/UniswapV4PositionManager.json",
        uniswap_v4::modifyLiquiditiesCall::SELECTOR,
        "UniV4PosMgr.modifyLiquidities",
    );
    assert_event_topic0(
        &reg,
        "abis/uniswap/UniswapV4PoolManager.json",
        uniswap_v4::Initialize::SIGNATURE_HASH,
        "UniV4.Initialize",
    );
    assert_event_topic0(
        &reg,
        "abis/uniswap/UniswapV4PoolManager.json",
        uniswap_v4::Swap::SIGNATURE_HASH,
        "UniV4.Swap",
    );
    assert_event_topic0(
        &reg,
        "abis/uniswap/UniswapV4PoolManager.json",
        uniswap_v4::ModifyLiquidity::SIGNATURE_HASH,
        "UniV4.ModifyLiquidity",
    );

    assert_fn_selector(
        &reg,
        "abis/tier2/CurveStableSwapNGPool.json",
        tier2::exchangeCall::SELECTOR,
        "CurveNG.exchange",
    );
    assert_fn_selector(
        &reg,
        "abis/tier2/CurveStableSwapNGPool.json",
        tier2::get_dyCall::SELECTOR,
        "CurveNG.get_dy",
    );
    assert_fn_selector(
        &reg,
        "abis/tier2/CurveStableSwapNGPool.json",
        tier2::get_virtual_priceCall::SELECTOR,
        "CurveNG.get_virtual_price",
    );
    assert_event_topic0(
        &reg,
        "abis/tier2/CurveStableSwapNGFactory.json",
        tier2::PlainPoolDeployed::SIGNATURE_HASH,
        "CurveFactory.PlainPoolDeployed",
    );

    assert_fn_selector(
        &reg,
        "abis/tier2/BalancerV3Vault.json",
        tier2::swapCall::SELECTOR,
        "BalancerV3.swap",
    );
    assert_event_topic0(
        &reg,
        "abis/tier2/BalancerV3Vault.json",
        tier2::Swap::SIGNATURE_HASH,
        "BalancerV3.Swap",
    );

    assert_fn_selector(
        &reg,
        "abis/tier2/MorphoBlue.json",
        tier2::supplyCall::SELECTOR,
        "Morpho.supply",
    );
    assert_fn_selector(
        &reg,
        "abis/tier2/MorphoBlue.json",
        tier2::withdrawCall::SELECTOR,
        "Morpho.withdraw",
    );
    assert_fn_selector(
        &reg,
        "abis/tier2/MorphoBlue.json",
        tier2::borrowCall::SELECTOR,
        "Morpho.borrow",
    );
    assert_fn_selector(
        &reg,
        "abis/tier2/MorphoBlue.json",
        tier2::repayCall::SELECTOR,
        "Morpho.repay",
    );
    assert_fn_selector(
        &reg,
        "abis/tier2/MorphoBlue.json",
        tier2::positionCall::SELECTOR,
        "Morpho.position",
    );
    assert_fn_selector(
        &reg,
        "abis/tier2/MorphoBlue.json",
        tier2::marketCall::SELECTOR,
        "Morpho.market",
    );

    assert_fn_selector(
        &reg,
        "abis/tier2/WstETH.json",
        tier2::wrapCall::SELECTOR,
        "WstETH.wrap",
    );
    assert_fn_selector(
        &reg,
        "abis/tier2/WstETH.json",
        tier2::unwrapCall::SELECTOR,
        "WstETH.unwrap",
    );
    assert_fn_selector(
        &reg,
        "abis/tier2/WstETH.json",
        tier2::stEthPerTokenCall::SELECTOR,
        "WstETH.stEthPerToken",
    );
}

#[test]
fn top50_catalog_and_manifest_resolution_cover_all_tier1_deployments() {
    let reg = load_registry();
    assert!(ALL_PROTOCOLS.len() >= 58);

    // Every Tier-1 manifest deployment resolves cleanly.
    assert!(!resolve_manifest_contracts(&reg, ProtocolId::Weth, Chain::EthereumMainnet).is_empty());
    assert!(!resolve_manifest_contracts(&reg, ProtocolId::Weth, Chain::Base).is_empty());
    assert!(!resolve_manifest_contracts(&reg, ProtocolId::AerodromeV2, Chain::Base).is_empty());
    assert!(
        !resolve_manifest_contracts(&reg, ProtocolId::AerodromeSlipstream, Chain::Base).is_empty()
    );
    assert!(!resolve_manifest_contracts(&reg, ProtocolId::VelodromeV2, Chain::Optimism).is_empty());
    assert!(
        !resolve_manifest_contracts(&reg, ProtocolId::VelodromeSlipstream, Chain::Optimism)
            .is_empty()
    );
    assert!(
        !resolve_manifest_contracts(&reg, ProtocolId::AaveV2, Chain::EthereumMainnet).is_empty()
    );
    assert!(!resolve_manifest_contracts(&reg, ProtocolId::AaveV3, Chain::Base).is_empty());
    assert!(
        !resolve_manifest_contracts(&reg, ProtocolId::AaveV4, Chain::EthereumMainnet).is_empty()
    );
    assert!(!resolve_manifest_contracts(&reg, ProtocolId::MoonwellCore, Chain::Base).is_empty());
    assert!(
        !resolve_manifest_contracts(&reg, ProtocolId::MoonwellMetaMorpho, Chain::Base).is_empty()
    );
    assert!(!resolve_manifest_contracts(&reg, ProtocolId::BeefyV7, Chain::Base).is_empty());
    assert!(!resolve_manifest_contracts(&reg, ProtocolId::BeefyClm, Chain::Base).is_empty());
    assert!(
        !resolve_manifest_contracts(&reg, ProtocolId::PendleV4, Chain::EthereumMainnet).is_empty()
    );
    assert!(!resolve_manifest_contracts(&reg, ProtocolId::SpectraV2, Chain::Base).is_empty());
    assert!(
        !resolve_manifest_contracts(&reg, ProtocolId::Makina, Chain::EthereumMainnet).is_empty()
    );
    assert!(
        !resolve_manifest_contracts(&reg, ProtocolId::UniswapV2, Chain::EthereumMainnet).is_empty()
    );
    assert!(!resolve_manifest_contracts(&reg, ProtocolId::UniswapV3, Chain::Base).is_empty());
    assert!(
        !resolve_manifest_contracts(&reg, ProtocolId::UniswapV4, Chain::EthereumMainnet).is_empty()
    );

    // Every DeFi protocol (non-infra) maps cleanly to a closed static ProtocolAdapter.
    for &id in ALL_PROTOCOLS {
        if matches!(id, ProtocolId::Multicall3 | ProtocolId::Permit2) {
            assert!(ProtocolAdapter::from_protocol_id(id).is_none());
        } else {
            let adapter_opt = ProtocolAdapter::from_protocol_id(id);
            assert!(adapter_opt.is_some(), "missing ProtocolAdapter for {id}");
            let adapter = adapter_opt.unwrap();
            assert_eq!(adapter.protocol_id(), id);
            assert_ne!(adapter.descriptor().display_name, "");
            assert_ne!(adapter.yield_metadata().attribution_note, "");
        }
    }
}
