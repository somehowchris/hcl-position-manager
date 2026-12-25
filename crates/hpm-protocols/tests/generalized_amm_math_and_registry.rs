//! Comprehensive unit & `proptest` suites for:
//! 1. Static 29-protocol live-verified `amm_registry` (EIP-55 parity against all verified addresses,
//!    manifest cross-check, Aero.xyz factory discovery fix).
//! 2. All 5 new exact `U256`/`U512` AMM curve math kernels (`curve_crypto`, `gyro`, `discrete_bin`,
//!    `pmm`, `shifted_cp`) + all 6 extended kernel flavors (`univ2`, `clmm`, `univ4`, `curve_ng`,
//!    `balancer`, `erc4626`).
//! 3. Unified 14-family `PoolSnapshot`, `PoolOverlay`, `apply_pool_swap`, `quote_pool_spot_rate_e18`,
//!    and `estimate_pool_gas` parity.

use std::path::PathBuf;

use alloy_primitives::{Address, B256, I256, U256};
use hpm_domain::{BlockRef, Chain, ProtocolId, SwapWireAbi, parse_eip55_address};
use hpm_pool_state::{
    AddressBytes, B256Bytes, BalancerFlavor, BinFlavor, ClmmFlavor, CurveStableFlavor, CustodyKind,
    GyroFlavor, HookPolicy, I256Bytes, NO_LINKED_POOL, PmmFlavor, PoolBitmaps, PoolFlags,
    PoolGraphCsr, PoolId, PoolKindTag, PoolLocator, PoolSnapshot, PoolSnapshotHeader, RangeU32,
    ShiftedFlavor, SingletonVariant, SolidlyCurveKind, TickWordCoverage, TokenFlags, TokenId,
    TokenMeta, U256Bytes, UniV2Flavor, UniV4PoolKey, VaultPauseState, WrapperMode,
};
use hpm_protocols::amm_registry::{
    AMM_VENUES, SINGLETON_GROUP_AMBIENT, SINGLETON_GROUP_BALANCER_V2, SINGLETON_GROUP_BALANCER_V3,
    SINGLETON_GROUP_EKUBO, SINGLETON_GROUP_NONE, SINGLETON_GROUP_PANCAKE_INFINITY,
    SINGLETON_GROUP_UNIV4, clmm_tick_lens_for_chain, distinct_protocol_count,
    distinct_protocol_family_count, gas_profile_for_wire_abi, router_for_venue,
    singleton_group_for_anchor, venue_by_factory, venues_by_factory, venues_for_chain,
    venues_for_pool_kind, venues_for_protocol, venues_for_protocol_on_chain,
};
use hpm_protocols::discovery::factories_for_chain;
use hpm_protocols::math::balancer::{
    BALANCER_AMP_PRECISION, BalancerExtendedView, quote_balancer_with_flavor,
};
use hpm_protocols::math::clmm::{
    ClmmPoolView, MAX_EKUBO_SQRT_RATIO, MAX_EKUBO_TICK, MIN_EKUBO_SQRT_RATIO, MIN_EKUBO_TICK,
    SwapDirection, get_ekubo_sqrt_ratio_at_tick, get_ekubo_tick_at_sqrt_ratio,
    get_sqrt_ratio_at_tick, quote_clmm_with_flavor, quote_ekubo_exact_in,
};
use hpm_protocols::math::curve_crypto::{
    CurveCryptoPoolView, crypto_dynamic_fee, newton_d, quote_curve_crypto_exchange,
    quote_curve_crypto_exchange_at_time,
};
use hpm_protocols::math::curve_ng::{CurveNgPoolView, quote_curve_with_flavor};
use hpm_protocols::math::discrete_bin::{
    DiscreteBinPoolView, LB_ID_OFFSET, lb_price_from_id_x128, lb_total_fee_wad,
    quote_discrete_bin_exact_in,
};
use hpm_protocols::math::erc4626::{Erc4626EdgeState, VaultDirection, quote_erc4626_with_mode};
use hpm_protocols::math::fixed::{Q128, WAD};
use hpm_protocols::math::gyro::{
    GyroEParams, GyroPoolView, derive_eclp_params, quote_gyro_exact_in,
};
use hpm_protocols::math::pendle::IMPLIED_RATE_TIME;
use hpm_protocols::math::pmm::{
    DODO_R_ABOVE_ONE, DODO_R_BELOW_ONE, DODO_R_ONE, ProactivePmmView, quote_pmm_exact_in,
};
use hpm_protocols::math::shifted_cp::{ShiftedCpPoolView, quote_shifted_cp_exact_in};
use hpm_protocols::math::univ2::{quote_exact_in_ppm, quote_univ2_with_flavor};
use hpm_protocols::math::univ4::{DYNAMIC_FEE_FLAG, quote_univ4_with_variant};
use hpm_protocols::{
    PoolOverlay, ProtocolError, apply_pool_swap, estimate_pool_gas, quote_pool_spot_rate_e18,
    quote_pool_swap,
};
use hpm_registry::ContractRegistry;
use proptest::prelude::{ProptestConfig, proptest};

fn workspace_contracts_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("contracts")
}

// ================================================================================================
// 1. Static 29-Protocol Registry & Aero.xyz Manifest Discovery Fix
// ================================================================================================

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies all 29 live-RPC-verified protocols and verbatim EIP-55 addresses across 4 chains"
)]
fn amm_registry_covers_all_29_protocols_and_verified_eip55_addresses() {
    assert_eq!(
        distinct_protocol_family_count(),
        29,
        "AMM_VENUES must encode all 29 live-RPC-verified protocol families"
    );
    assert!(
        distinct_protocol_count() >= 29,
        "distinct ProtocolId count must be >= 29 (got {})",
        distinct_protocol_count()
    );

    // Every chain (Eth, Base, OP, Arb) has verified venues.
    for chain in [
        Chain::EthereumMainnet,
        Chain::Base,
        Chain::Optimism,
        Chain::ArbitrumOne,
    ] {
        assert!(
            venues_for_chain(chain).count() >= 8,
            "chain {chain:?} should have >= 8 verified venue deployments"
        );
    }

    // Structural sanity on every descriptor in AMM_VENUES.
    for v in AMM_VENUES {
        assert_ne!(
            v.factory_or_vault,
            Address::ZERO,
            "zero anchor in {}",
            v.label
        );
        assert_ne!(v.protocol_family, "");
        assert_ne!(v.label, "");
        assert!(v.base_gas_units > 0);
        if let Some(r) = v.router {
            assert_ne!(r, Address::ZERO, "zero router in {}", v.label);
        }
        if let Some(l) = v.lens_or_quoter {
            assert_ne!(l, Address::ZERO, "zero lens/quoter in {}", v.label);
        }
        if let Some(a) = v.aux_address {
            assert_ne!(a, Address::ZERO, "zero aux in {}", v.label);
        }
        let meta = v.to_pool_venue_meta();
        assert_eq!(meta.protocol_id, v.protocol_id);
        assert_eq!(meta.version, v.version);
        assert_eq!(meta.wire_abi, v.wire_abi);
        assert_eq!(meta.venue_anchor.to_address(), v.factory_or_vault);
        assert_eq!(meta.base_gas_units, v.base_gas_units);
        assert_eq!(meta.per_step_gas_units, v.per_step_gas_units);
        assert_eq!(meta.singleton_group, v.singleton_group);

        let gp = v.gas_profile();
        assert_eq!(gp.base_gas_units, v.base_gas_units);
        assert_eq!(gp.per_step_gas_units, v.per_step_gas_units);
        assert!(gp.warm_singleton_gas_units <= gp.base_gas_units);
        assert!(gp.l1_calldata_bytes > 0);
    }

    // Singleton wire ABIs strictly discount warm intra-singleton hops.
    for abi in [
        SwapWireAbi::UniV4Singleton,
        SwapWireAbi::PancakeInfinity,
        SwapWireAbi::BalancerV2Vault,
        SwapWireAbi::BalancerV3Router,
        SwapWireAbi::AmbientCroc,
        SwapWireAbi::EkuboCore,
    ] {
        let gp = gas_profile_for_wire_abi(abi);
        assert!(
            gp.warm_singleton_gas_units < gp.base_gas_units,
            "singleton ABI {abi:?} should discount warm gas"
        );
    }

    // Verify EVERY canonical EIP-55 address from live RPC audit (#796) is checksum-valid and present!
    let verified_anchors: &[(Chain, &str)] = &[
        // 1. Aero.xyz (Base)
        (Chain::Base, "0x7b2A2c12dC5Ea2a31455952a05031C3E4BB28F3E"),
        (Chain::Base, "0x9CB220581b91b0C83223012FE69688b92aD07a76"),
        (Chain::Base, "0x8E6a9FCd1d638CC760Ffba397605Fe3355dE76D2"),
        (Chain::Base, "0x78589E876edcEbdce72ee3436ab3c9AD3a7cEF2D"),
        // 2. Aerodrome (Base)
        (Chain::Base, "0x5C3F18F06CC09CA1910767A34a20F771039E37C0"),
        (Chain::Base, "0x420DD381b31aEf6683db6B902084cB0FFECe40Da"),
        (Chain::Base, "0x5e7BB104d84c7CB9B682AaC2F3d509f5F406809A"),
        (Chain::Base, "0xf8f2eB4940CFE7d13603DDDD87f123820Fc061Ef"),
        // 3. Velodrome (OP)
        (
            Chain::Optimism,
            "0xF1046053aa5682b4F9a81b5481394DA16BE5FF5a",
        ),
        (
            Chain::Optimism,
            "0xCc0bDDB707055e04e497aB22a59c2aF4391cd12F",
        ),
        // 4. Uniswap v2/v3/v4 (all 4 chains)
        (
            Chain::EthereumMainnet,
            "0x5C69bEe701ef814a2B6a3EDD4B1652CB9cc5aA6f",
        ),
        (Chain::Base, "0x8909Dc15e40173Ff4699343b6eB8132c65e18eC6"),
        (
            Chain::Optimism,
            "0x0c3c1c532F1e39EdF36BE9Fe0bE1410313E074Bf",
        ),
        (
            Chain::ArbitrumOne,
            "0xf1D7CC64Fb4452F05c498126312eBE29f30Fbcf9",
        ),
        (
            Chain::EthereumMainnet,
            "0x1F98431c8aD98523631AE4a59f267346ea31F984",
        ),
        (Chain::Base, "0x33128a8fC17869897dcE68Ed026d694621f6FDfD"),
        (
            Chain::Optimism,
            "0x1F98431c8aD98523631AE4a59f267346ea31F984",
        ),
        (
            Chain::ArbitrumOne,
            "0x1F98431c8aD98523631AE4a59f267346ea31F984",
        ),
        (
            Chain::EthereumMainnet,
            "0x000000000004444c5dc75cB358380D2e3dE08A90",
        ),
        (Chain::Base, "0x498581fF718922c3f8e6A244956aF099B2652b2b"),
        (
            Chain::Optimism,
            "0x9a13F98Cb987694C9F086b1F5eB990EeA8264Ec3",
        ),
        (
            Chain::ArbitrumOne,
            "0x360E68faCcca8cA495c1B759Fd9EEe466db9FB32",
        ),
        // 5. Curve (AddressProviderNG, StableNG, TwoCryptoNG, TriCryptoNG, Legacy)
        (
            Chain::EthereumMainnet,
            "0x5ffe7FB82894076ECB99A30D6A32e969e6e35E98",
        ),
        (
            Chain::EthereumMainnet,
            "0x6A8cbed756804B16E05E741eDaBd5cB544AE21bf",
        ),
        (Chain::Base, "0xd2002373543Ce3527023C75e7518C274A51ce712"),
        (
            Chain::Optimism,
            "0x5eeE3091f747E60a045a2E715a4c71e600e31F6E",
        ),
        (
            Chain::ArbitrumOne,
            "0x9AF14D26075f142eb3F292D5065EB3faa646167b",
        ),
        (
            Chain::EthereumMainnet,
            "0x98EE851a00abeE0d95D08cF4CA2BdCE32aeaAF7F",
        ),
        (Chain::Base, "0xc9Fe0C63Af9A39402e8a5514f9c43Af0322b665F"),
        (
            Chain::Optimism,
            "0x98EE851a00abeE0d95D08cF4CA2BdCE32aeaAF7F",
        ),
        (
            Chain::ArbitrumOne,
            "0x98EE851a00abeE0d95D08cF4CA2BdCE32aeaAF7F",
        ),
        (
            Chain::EthereumMainnet,
            "0x0c0e5f2fF0ff18a3be9b835635039256dC4B4963",
        ),
        (Chain::Base, "0xA5961898870943c68037F6848d2D866Ed2016bcB"),
        (
            Chain::Optimism,
            "0xc6C09471Ee39C7E30a067952FcC89c8922f9Ab53",
        ),
        (
            Chain::ArbitrumOne,
            "0xbC0797015fcFc47d9C1856639CaE50D0e69FbEE8",
        ),
        (
            Chain::EthereumMainnet,
            "0x90E00ACe148ca3b23Ac1bC8C240C2a7Dd9c2d7f5",
        ),
        (
            Chain::EthereumMainnet,
            "0xB9fC157394Af804a3578134A6585C0dc9cc990d4",
        ),
        (
            Chain::EthereumMainnet,
            "0x8F942C20D02bEfc377D41445793068908E2250D0",
        ),
        (
            Chain::EthereumMainnet,
            "0xF18056Bbd320E96A48e3Fbf8bC061322531aac99",
        ),
        (
            Chain::EthereumMainnet,
            "0x4F8846Ae9380B90d2E71D5e3D042dff3E7ebb40d",
        ),
        (
            Chain::Optimism,
            "0xC5cfaDA84E902aD92DD40194f0883ad49639b023",
        ),
        (
            Chain::Optimism,
            "0x2db0E83599a91b508Ac268a6197b8B14F5e72840",
        ),
        (
            Chain::Optimism,
            "0x7DA64233Fefb352f8F501B357c018158ED8aA455",
        ),
        (
            Chain::ArbitrumOne,
            "0x445FE580eF8d70FF569aB36e80c647af338db351",
        ),
        (
            Chain::ArbitrumOne,
            "0xb17b674D9c5CB2e441F8e196a2f048A81355d031",
        ),
        (
            Chain::ArbitrumOne,
            "0x0E9fBb167DF83EdE3240D6a5fa5d40c6C6851e15",
        ),
        // 6. Convex
        (
            Chain::EthereumMainnet,
            "0xF403C135812408BFbE8713b5A23a04b3D48AAE31",
        ),
        (
            Chain::ArbitrumOne,
            "0xF403C135812408BFbE8713b5A23a04b3D48AAE31",
        ),
        (
            Chain::EthereumMainnet,
            "0x8014595F2AB54cD7c604B00E9fb932176fDc86Ae",
        ),
        // 7. Balancer v2 & v3
        (
            Chain::EthereumMainnet,
            "0xBA12222222228d8Ba445958a75a0704d566BF2C8",
        ),
        (Chain::Base, "0xBA12222222228d8Ba445958a75a0704d566BF2C8"),
        (
            Chain::Optimism,
            "0xBA12222222228d8Ba445958a75a0704d566BF2C8",
        ),
        (
            Chain::ArbitrumOne,
            "0xBA12222222228d8Ba445958a75a0704d566BF2C8",
        ),
        (
            Chain::EthereumMainnet,
            "0xbA1333333333a1BA1108E8412f11850A5C319bA9",
        ),
        (Chain::Base, "0xbA1333333333a1BA1108E8412f11850A5C319bA9"),
        (
            Chain::Optimism,
            "0xbA1333333333a1BA1108E8412f11850A5C319bA9",
        ),
        (
            Chain::ArbitrumOne,
            "0xbA1333333333a1BA1108E8412f11850A5C319bA9",
        ),
        // 8. Gyroscope
        (Chain::Base, "0x5F6848976C2914403B425F18B589A65772F082E3"),
        // 9. CoW AMM
        (
            Chain::EthereumMainnet,
            "0xf76c421bAb7df8548604E60deCCcE50477C10462",
        ),
        (Chain::Base, "0x03362f847B4fAbC12e1Ce98b6b59F94401E4588e"),
        (
            Chain::ArbitrumOne,
            "0xE0e2Ba143EE5268DA87D529949a2521115987302",
        ),
        // 10. SushiSwap v2/v3
        (
            Chain::EthereumMainnet,
            "0xC0AEe478e3658e2610c5F7A4A2E1777cE9e4f2Ac",
        ),
        (Chain::Base, "0x71524B4f93c58fcbF659783284E38825f0622859"),
        (
            Chain::Optimism,
            "0xFbc12984689e5f15626Bad03Ad60160Fe98B303C",
        ),
        (
            Chain::ArbitrumOne,
            "0xc35DADB65012eC5796536bD9864eD8773aBc74C4",
        ),
        (
            Chain::EthereumMainnet,
            "0xbACEB8eC6b9355Dfc0269C18bac9d6E2Bdc29C4F",
        ),
        (Chain::Base, "0xc35DADB65012eC5796536bD9864eD8773aBc74C4"),
        (
            Chain::Optimism,
            "0x9c6522117e2ed1fE5bdb72bb0eD5E3f2bdE7DBe0",
        ),
        (
            Chain::ArbitrumOne,
            "0x1af415a1EbA07a4986a52B6f2e7dE7003D82231e",
        ),
        // 11. PancakeSwap v2/v3
        (
            Chain::EthereumMainnet,
            "0x1097053Fd2ea711dad45caCcc45EfF7548fCB362",
        ),
        (Chain::Base, "0x02a84c1b3BBD7401a5f7fa98a384EBC70bB5749E"),
        (
            Chain::ArbitrumOne,
            "0x02a84c1b3BBD7401a5f7fa98a384EBC70bB5749E",
        ),
        (
            Chain::EthereumMainnet,
            "0x0BFbCF9fa4f9C56B0F40a671Ad40E0805A091865",
        ),
        (Chain::Base, "0x0BFbCF9fa4f9C56B0F40a671Ad40E0805A091865"),
        (
            Chain::ArbitrumOne,
            "0x0BFbCF9fa4f9C56B0F40a671Ad40E0805A091865",
        ),
        // 12. Maverick v1/v2
        (
            Chain::EthereumMainnet,
            "0xEb6625D65a0553c9dBc64449e56abFe519bd9c9B",
        ),
        (Chain::Base, "0xB2855783a346735e4AAe0c1eb894DEf861Fa9b45"),
        (
            Chain::EthereumMainnet,
            "0x0A7e848Aca42d879EF06507Fca0E7b33A0a63c1e",
        ),
        (Chain::Base, "0x0A7e848Aca42d879EF06507Fca0E7b33A0a63c1e"),
        (
            Chain::ArbitrumOne,
            "0x0A7e848Aca42d879EF06507Fca0E7b33A0a63c1e",
        ),
        // 13. Fluid DEX
        (
            Chain::EthereumMainnet,
            "0x91716C4EDA1Fb55e84Bf8b4c7085f84285c19085",
        ),
        (Chain::Base, "0x91716C4EDA1Fb55e84Bf8b4c7085f84285c19085"),
        (
            Chain::ArbitrumOne,
            "0x91716C4EDA1Fb55e84Bf8b4c7085f84285c19085",
        ),
        // 14. Trader Joe / LFJ LB v2.1 & v2.2
        (
            Chain::EthereumMainnet,
            "0xDC8d77b69155c7E68A95a4fb0f06a71FF90B943a",
        ),
        (
            Chain::ArbitrumOne,
            "0x8e42f2F4101563bF679975178e880FD87d3eFd4e",
        ),
        (
            Chain::ArbitrumOne,
            "0xb43120c4745967fa9b93E79C149E66B0f2D6Fe0c",
        ),
        // 15. KyberSwap Classic & Elastic
        (
            Chain::EthereumMainnet,
            "0x833e4083B7ae46CeA85695c4f7ed25CDAd8886dE",
        ),
        (
            Chain::EthereumMainnet,
            "0xC7a590291e07B9fe9E64b86c58fD8fC764308C4A",
        ),
        (
            Chain::Optimism,
            "0xC7a590291e07B9fe9E64b86c58fD8fC764308C4A",
        ),
        (
            Chain::ArbitrumOne,
            "0xC7a590291e07B9fe9E64b86c58fD8fC764308C4A",
        ),
        // 16. Ambient / CrocSwap
        (
            Chain::EthereumMainnet,
            "0xAaAaAAAaA24eEeb8d57D431224f73832bC34f688",
        ),
        // 17. Camelot v2/v3
        (
            Chain::ArbitrumOne,
            "0x6EcCab422D763aC031210895C81787E87B43A652",
        ),
        (
            Chain::ArbitrumOne,
            "0x1a3c9B1d2F0529D97f2afC5136Cc23e58f1FD35B",
        ),
        // 18. Ramses v1/v2/v3
        (
            Chain::ArbitrumOne,
            "0xAAA20D08e59F6561f242b08513D36266C5A29415",
        ),
        (
            Chain::ArbitrumOne,
            "0xAA2cd7477c451E703f3B9Ba5663334914763edF8",
        ),
        (
            Chain::ArbitrumOne,
            "0xd0019e86edB35E1fedaaB03aED5c3c60f115d28b",
        ),
        // 19. AlienBase v2/v3
        (Chain::Base, "0x3E84D913803b02A4a7f027165E8cA42C14C0FdE7"),
        (Chain::Base, "0x0Fd83557b2be93617c9C1C1B6fd549401C74558C"),
        // 20. BaseSwap v2/v3
        (Chain::Base, "0xFDa619b6d20975be80A10332cD39b9a4b0FAa8BB"),
        (Chain::Base, "0x38015D05f4fEC8AFe15D7cc0386a126574e8077B"),
        // 21. SwapBased v2/v3
        (Chain::Base, "0x04C9f118d21e8B767D2e50C946f0cC9F6C367300"),
        (Chain::Base, "0xb5620F90e803C7F957A9EF351B8DB3C746021BEa"),
        // 22. DODO DVM & DSP
        (
            Chain::EthereumMainnet,
            "0x72d220cE168C4f361dD4deE5D826a01AD8598f6C",
        ),
        (Chain::Base, "0x0226fCE8c969604C3A0AD19c37d1FAFac73e13c2"),
        (
            Chain::ArbitrumOne,
            "0xDa4c4411c55B0785e501332354A036c04833B72b",
        ),
        (
            Chain::EthereumMainnet,
            "0x6fdDB76c93299D985f4d3FC7ac468F9A168577A4",
        ),
        (Chain::Base, "0x200D866Edf41070DE251Ef92715a6Ea825A5Eb80"),
        (
            Chain::ArbitrumOne,
            "0xC8fE2440744dcd733246a4dB14093664DEFD5A53",
        ),
        // 23. Fraxswap TWAMM
        (
            Chain::EthereumMainnet,
            "0x43eC799eAdd63848443E2347C49f5f52e8Fe0F6f",
        ),
        (
            Chain::ArbitrumOne,
            "0x8374A74A728f06bEa6B7259C68AA7BBB732bfeaD",
        ),
        // 24. Bancor v3 & Carbon DeFi
        (
            Chain::EthereumMainnet,
            "0xeEF417e1D5CC832e619ae18D2F140De2999dD4fB",
        ),
        (
            Chain::EthereumMainnet,
            "0xC537e898CD774e2dCBa3B14Ea6f34C93d5eA45e1",
        ),
        (Chain::Base, "0xfbF069Dbbf453C1ab23042083CFa980B3a672BbA"),
        // 25. WOOFi sPMM
        (Chain::Base, "0x5520385bFcf07Ec87C4c53A7d8d65595Dff69FA4"),
        (
            Chain::Optimism,
            "0x5520385bFcf07Ec87C4c53A7d8d65595Dff69FA4",
        ),
        (
            Chain::ArbitrumOne,
            "0x5520385bFcf07Ec87C4c53A7d8d65595Dff69FA4",
        ),
        // 26. Ekubo Core
        (
            Chain::EthereumMainnet,
            "0xe0e0e08A6A4b9Dc7bD67BCB7aadE5cF48157d444",
        ),
        // 27. SmarDex
        (
            Chain::EthereumMainnet,
            "0xB878DC600550367e14220d4916Ff678fB284214F",
        ),
        (Chain::Base, "0xdd4536dD9636564D891c919416880a3e250f975A"),
        (
            Chain::ArbitrumOne,
            "0x41A00e3FbE7F479A99bA6822704d9c5dEB611F22",
        ),
        // 28. Pendle v3/v6
        (
            Chain::EthereumMainnet,
            "0x1A6fCc85557BC4fB7B534ed835a03EF056552D52",
        ),
        (
            Chain::EthereumMainnet,
            "0x6d247b1c044fA1E22e6B04fA9F71Baf99EB29A9f",
        ),
        (Chain::Base, "0x81E80A50E56d10C501fF17B5Fe2F662bd9EA4590"),
        // 29. Spectra v2 + ERC-4626/LSTs
        (
            Chain::EthereumMainnet,
            "0x4973b53b300d64ab72147EFF8C9d962f6b1dA02e",
        ),
        (Chain::Base, "0x786Da12e9836a9ff9b7d92e8bac1C849e2ACe378"),
    ];

    for &(chain, hex) in verified_anchors {
        let parsed = parse_eip55_address(hex);
        assert!(
            parsed.is_ok(),
            "invalid EIP-55 checksum for {hex}: {parsed:?}"
        );
        let addr = parsed.unwrap();
        let found = venue_by_factory(chain, addr);
        assert!(
            found.is_some(),
            "verified anchor {hex} on {chain:?} missing from AMM_VENUES"
        );
    }

    // Check singleton_group_for_anchor across all singleton architectures.
    assert_eq!(
        singleton_group_for_anchor(
            Chain::EthereumMainnet,
            parse_eip55_address("0x000000000004444c5dc75cB358380D2e3dE08A90").unwrap()
        ),
        SINGLETON_GROUP_UNIV4
    );

    // Check manifest-pinned canonical TickLens parity across all 4 chains & AeroCl safety guard.
    let manifest_registry = ContractRegistry::load_from_dir(&workspace_contracts_dir()).unwrap();
    for (chain, id) in [
        (Chain::EthereumMainnet, "uniswap_v3_tick_lens_eth"),
        (Chain::Optimism, "uniswap_v3_tick_lens_op"),
        (Chain::Base, "uniswap_v3_tick_lens_base"),
        (Chain::ArbitrumOne, "uniswap_v3_tick_lens_arb"),
    ] {
        let pinned = manifest_registry
            .iter_contracts()
            .find(|c| c.id.as_str() == id);
        assert!(pinned.is_some(), "missing manifest contract {id}");
        let pinned = pinned.unwrap();
        assert_eq!(pinned.chain_id, chain.chain_id());
        assert_eq!(
            clmm_tick_lens_for_chain(chain, PoolKindTag::UniV3),
            Some(pinned.address),
            "amm_registry TickLens must equal manifest pin {id}"
        );
        // Slipstream AeroCl ticks(int24) returns 10 fields vs UniV3's 8, so UniV3 TickLens
        // must never be dispatched for AeroCl.
        assert_eq!(clmm_tick_lens_for_chain(chain, PoolKindTag::AeroCl), None);
        assert_eq!(clmm_tick_lens_for_chain(chain, PoolKindTag::UniV4), None);
    }
    assert_eq!(
        singleton_group_for_anchor(
            Chain::Base,
            parse_eip55_address("0xBA12222222228d8Ba445958a75a0704d566BF2C8").unwrap()
        ),
        SINGLETON_GROUP_BALANCER_V2
    );
    assert_eq!(
        singleton_group_for_anchor(
            Chain::ArbitrumOne,
            parse_eip55_address("0xbA1333333333a1BA1108E8412f11850A5C319bA9").unwrap()
        ),
        SINGLETON_GROUP_BALANCER_V3
    );
    assert_eq!(
        singleton_group_for_anchor(
            Chain::EthereumMainnet,
            parse_eip55_address("0xAaAaAAAaA24eEeb8d57D431224f73832bC34f688").unwrap()
        ),
        SINGLETON_GROUP_AMBIENT
    );
    assert_eq!(
        singleton_group_for_anchor(
            Chain::EthereumMainnet,
            parse_eip55_address("0xe0e0e08A6A4b9Dc7bD67BCB7aadE5cF48157d444").unwrap()
        ),
        SINGLETON_GROUP_EKUBO
    );
    assert_eq!(
        singleton_group_for_anchor(
            Chain::EthereumMainnet,
            parse_eip55_address("0x5C69bEe701ef814a2B6a3EDD4B1652CB9cc5aA6f").unwrap()
        ),
        SINGLETON_GROUP_NONE
    );
    assert_ne!(SINGLETON_GROUP_PANCAKE_INFINITY, SINGLETON_GROUP_NONE);

    // Check router_for_venue + anchor lookup (each vault registered once per chain so discovery never duplicates).
    let bal_v3_eth = parse_eip55_address("0xbA1333333333a1BA1108E8412f11850A5C319bA9").unwrap();
    assert_eq!(
        venues_by_factory(Chain::EthereumMainnet, bal_v3_eth).count(),
        1
    );
    assert_eq!(venues_for_protocol(ProtocolId::BalancerV3).count(), 4);
    assert_eq!(
        router_for_venue(
            Chain::Base,
            ProtocolId::AeroMetaDex,
            parse_eip55_address("0x9CB220581b91b0C83223012FE69688b92aD07a76").unwrap()
        ),
        Some(parse_eip55_address("0x0fEf9e88A7b76BCDBF451780C6774FE32965Ee98").unwrap())
    );
    assert_eq!(
        router_for_venue(Chain::ArbitrumOne, ProtocolId::WooFi, Address::ZERO),
        Some(parse_eip55_address("0x4c4AF8DBc524681930a27b2F1Af5bcC8062E6fB7").unwrap())
    );
    assert_eq!(venues_for_protocol(ProtocolId::UniswapV3).count(), 4);
    assert_eq!(
        venues_for_protocol_on_chain(ProtocolId::AeroMetaDex, Chain::Base).count(),
        4
    );
    assert!(venues_for_pool_kind(Chain::ArbitrumOne, PoolKindTag::DiscreteBin).count() >= 3);
}

#[test]
fn aero_manifest_factory_discovery_fix_and_manifest_pin_parity() {
    let reg = ContractRegistry::load_from_dir(&workspace_contracts_dir())
        .expect("contracts/manifest.toml should load cleanly");
    let base_factories = factories_for_chain(&reg, Chain::Base);

    let aero_factories: Vec<_> = base_factories
        .iter()
        .filter(|f| f.protocol == ProtocolId::AeroMetaDex)
        .collect();

    // Must return all 5 pinned Aero.xyz factory/registry/hook contracts on Base!
    let expected: &[(&str, &str, Option<PoolKindTag>)] = &[
        (
            "aero_cl_factory_base",
            "0x9CB220581b91b0C83223012FE69688b92aD07a76",
            Some(PoolKindTag::AeroCl),
        ),
        (
            "aero_v2_volatile_pool_factory_base",
            "0x8E6a9FCd1d638CC760Ffba397605Fe3355dE76D2",
            Some(PoolKindTag::AeroV2),
        ),
        (
            "aero_v2_stable_pool_factory_base",
            "0x78589E876edcEbdce72ee3436ab3c9AD3a7cEF2D",
            Some(PoolKindTag::AeroV2),
        ),
        (
            "aero_factory_registry_base",
            "0x7b2A2c12dC5Ea2a31455952a05031C3E4BB28F3E",
            Some(PoolKindTag::AeroV2),
        ),
        (
            "aero_cl_dynamic_swap_fee_hook_base",
            "0xC0ed888AfE87ed1AcF01D9f19bB850159e3ce434",
            None,
        ),
    ];
    for &(id, addr_hex, kind) in expected {
        let addr = parse_eip55_address(addr_hex).unwrap();
        let found = aero_factories
            .iter()
            .find(|f| f.manifest_contract_id.as_ref() == id);
        assert!(
            found.is_some(),
            "missing Aero factory/hook {id} in factories_for_chain"
        );
        let entry = found.unwrap();
        assert_eq!(entry.address, addr);
        assert_eq!(entry.pool_kind, kind);
        if kind.is_some() {
            assert!(entry.creation_event_topic0.is_some());
        } else {
            assert!(entry.creation_event_topic0.is_none());
        }
    }

    // Cross-check EVERY `manifest_pinned == true` entry in AMM_VENUES actually exists in
    // `contracts/manifest.toml` on the exact same chain with the exact same address!
    for v in AMM_VENUES.iter().filter(|v| v.manifest_pinned) {
        let matched = reg
            .iter_contracts()
            .any(|c| c.chain_id == v.chain.chain_id() && c.address == v.factory_or_vault);
        assert!(
            matched,
            "manifest_pinned venue `{}` ({:?} {:?}) not found in contracts/manifest.toml",
            v.label, v.chain, v.factory_or_vault
        );
    }
}

// ================================================================================================
// 2. Curve CryptoSwap (TwoCrypto-NG & TriCrypto-NG)
// ================================================================================================

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers TwoCrypto-NG and TriCrypto-NG Newton convergence, dynamic fee, and all 6 directed pairs"
)]
fn curve_crypto_twocrypto_and_tricrypto_convergence_dynamic_fee_and_roundtrip() {
    // 2-coin TwoCrypto-NG: USDC (6 dec, coin 0) / WETH (18 dec, coin 1 @ $3,000)
    let bal_usdc = U256::from(3_000_000u64) * U256::from(1_000_000u64); // $3M
    let bal_weth = U256::from(1_000u64) * WAD; // 1,000 ETH ($3M)
    let prec_2 = [U256::from(1_000_000_000_000u64), U256::from(1u64)];
    let ps_2 = [WAD, U256::from(3_000u64) * WAD];
    let balances_2 = [bal_usdc, bal_weth];
    let xp_bal = [
        U256::from(3_000_000u64) * WAD,
        U256::from(3_000_000u64) * WAD,
    ];
    let a_two = U256::from(400_000u64);
    let gamma_two = U256::from(145_000_000_000_000u64);
    let d_pre = newton_d(a_two, gamma_two, &xp_bal).unwrap();
    let view_2 = CurveCryptoPoolView {
        balances: &balances_2,
        price_scale: &ps_2,
        precisions: &prec_2,
        a: a_two,
        gamma: gamma_two,
        d: d_pre,
        mid_fee: 26_000_000, // 0.26%
        out_fee: 45_000_000, // 0.45%
        fee_gamma: U256::from(230_000_000_000_000u64),
        admin_fee: 5_000_000_000,
    };

    // Balanced pool fee sits at mid_fee; imbalanced pool fee rises strictly toward out_fee!
    let xp_imbal = [U256::from(5_500_000u64) * WAD, U256::from(500_000u64) * WAD];
    let fee_bal =
        crypto_dynamic_fee(&xp_bal, view_2.mid_fee, view_2.out_fee, view_2.fee_gamma).unwrap();
    let fee_imbal =
        crypto_dynamic_fee(&xp_imbal, view_2.mid_fee, view_2.out_fee, view_2.fee_gamma).unwrap();
    assert_eq!(fee_bal, view_2.mid_fee);
    assert!(fee_imbal > fee_bal && fee_imbal <= view_2.out_fee);

    // Monotonicity + invariant conservation + round-trip non-profit on TwoCrypto.
    let dx_small = U256::from(10_000u64) * U256::from(1_000_000u64); // $10k USDC
    let dx_big = U256::from(100_000u64) * U256::from(1_000_000u64); // $100k USDC
    let q_small = quote_curve_crypto_exchange(&view_2, 0, 1, dx_small).unwrap();
    let q_big = quote_curve_crypto_exchange(&view_2, 0, 1, dx_big).unwrap();
    assert!(q_big.amount_out > q_small.amount_out);
    // $10k at $3,000/ETH should yield ~3.32 ETH (well within [3.0, 3.34] ETH).
    assert!(q_small.amount_out > U256::from(3u64) * WAD);
    assert!(q_small.amount_out < U256::from(3_340_000_000_000_000_000u128));

    let post_xp = [
        q_big.new_balance_in * prec_2[0],
        (q_big.new_balance_out * prec_2[1] * ps_2[1]) / WAD,
    ];
    let d_post = newton_d(view_2.a, view_2.gamma, &post_xp).unwrap();
    assert!(
        d_post >= d_pre,
        "CryptoSwap invariant D must never decrease"
    );

    // Round-trip: sell received WETH back into post-swap pool -> strictly <= dx_big.
    let post_bal_2 = [q_big.new_balance_in, q_big.new_balance_out];
    let post_view_2 = CurveCryptoPoolView {
        balances: &post_bal_2,
        d: d_post,
        ..view_2
    };
    let q_back = quote_curve_crypto_exchange(&post_view_2, 1, 0, q_big.amount_out).unwrap();
    assert!(q_back.amount_out <= dx_big);

    // 3-coin TriCrypto-NG: USDT (6 dec) / WBTC (8 dec @ $60k) / WETH (18 dec @ $3k).
    let balances_3 = [
        U256::from(6_000_000u64) * U256::from(1_000_000u64), // $6M USDT
        U256::from(100u64) * U256::from(100_000_000u64),     // 100 WBTC ($6M)
        U256::from(2_000u64) * WAD,                          // 2,000 WETH ($6M)
    ];
    let prec_3 = [
        U256::from(1_000_000_000_000u64),
        U256::from(10_000_000_000u64),
        U256::from(1u64),
    ];
    let ps_3 = [WAD, U256::from(60_000u64) * WAD, U256::from(3_000u64) * WAD];
    let view_3 = CurveCryptoPoolView {
        balances: &balances_3,
        price_scale: &ps_3,
        precisions: &prec_3,
        a: U256::from(1_707_629u64),
        gamma: U256::from(11_809_167_828_997u64),
        d: U256::ZERO, // recomputed internally via newton_d
        mid_fee: 3_000_000,
        out_fee: 30_000_000,
        fee_gamma: U256::from(500_000_000_000_000u64),
        admin_fee: 5_000_000_000,
    };

    let trade_inputs = [
        U256::from(60_000u64) * U256::from(1_000_000u64), // $60k USDT
        U256::from(100_000_000u64),                       // 1 WBTC
        U256::from(20u64) * WAD,                          // 20 WETH
    ];
    for i in 0..3 {
        for j in 0..3 {
            if i == j {
                continue;
            }
            let dx = *trade_inputs.get(i).unwrap();
            let q = quote_curve_crypto_exchange(&view_3, i, j, dx).unwrap();
            assert!(q.amount_out > U256::ZERO);
            let mut next_bal = balances_3;
            *next_bal.get_mut(i).unwrap() = q.new_balance_in;
            *next_bal.get_mut(j).unwrap() = q.new_balance_out;
            let next_view = CurveCryptoPoolView {
                balances: &next_bal,
                ..view_3
            };
            let q_rev = quote_curve_crypto_exchange(&next_view, j, i, q.amount_out).unwrap();
            assert!(
                q_rev.amount_out <= dx,
                "TriCrypto roundtrip ({i}->{j}->{i}) must never profit trader"
            );
        }
    }

    // Zero input fails closed.
    assert!(matches!(
        quote_curve_crypto_exchange(&view_2, 0, 1, U256::ZERO),
        Err(ProtocolError::ZeroInputAmount)
    ));
}

// ================================================================================================
// 3. Gyroscope (Gyro2 / Gyro3 / GyroE)
// ================================================================================================

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers Gyro2 (2-CLP), Gyro3 (3-CLP), and GyroE (stable + asymmetric LST E-CLP)"
)]
fn gyro_2clp_3clp_and_eclp_conservation_monotonicity_and_roundtrip() {
    let wad_i = I256::try_from(WAD).unwrap();
    let b = U256::from(1_000_000u64) * WAD;
    let dx_small = U256::from(10_000u64) * WAD;
    let dx_big = U256::from(100_000u64) * WAD;

    // 1. Gyro2 (2-CLP) tight stable range [0.9801, 1.0201] (sqrt_alpha = 0.99, sqrt_beta = 1.01).
    let g2_params = GyroEParams {
        c: I256::ZERO,
        s: I256::ZERO,
        alpha: I256::try_from(990_000_000_000_000_000u128).unwrap(),
        beta: I256::try_from(1_010_000_000_000_000_000u128).unwrap(),
        lambda: wad_i,
        tau_alpha_x: I256::ZERO,
        tau_alpha_y: I256::ZERO,
        tau_beta_x: I256::ZERO,
        tau_beta_y: I256::ZERO,
        u: I256::ZERO,
        v: I256::ZERO,
        w: I256::ZERO,
        z: I256::ZERO,
        d_sq: I256::ZERO,
    };
    let g2_bal = [b, b];
    let g2_scale = [WAD, WAD];
    let two_clp_view = GyroPoolView {
        flavor: GyroFlavor::Gyro2,
        balances: &g2_bal,
        scaling_factors: &g2_scale,
        swap_fee_wad: 1_000_000_000_000_000, // 0.1%
        params: g2_params,
    };
    let two_small = quote_gyro_exact_in(&two_clp_view, 0, 1, dx_small).unwrap();
    let two_big = quote_gyro_exact_in(&two_clp_view, 0, 1, dx_big).unwrap();
    let uni_cmp = quote_exact_in_ppm(b, b, dx_big, 1_000).unwrap();
    assert!(two_big.amount_out > two_small.amount_out);
    assert!(
        two_big.amount_out > uni_cmp.amount_out,
        "concentrated Gyro2 must beat UniV2 near peg"
    );
    let g2_post_bal = [two_big.new_balance_in, two_big.new_balance_out];
    let g2_rev = quote_gyro_exact_in(
        &GyroPoolView {
            balances: &g2_post_bal,
            ..two_clp_view
        },
        1,
        0,
        two_big.amount_out,
    )
    .unwrap();
    assert!(g2_rev.amount_out <= dx_big);
    // Reserve depletion fails closed.
    assert!(matches!(
        quote_gyro_exact_in(&two_clp_view, 0, 1, b * U256::from(5u64)),
        Err(ProtocolError::InsufficientLiquidity { .. })
    ));

    // 2. Gyro3 (3-CLP) with root3_alpha = 0.95.
    let g3_params = GyroEParams {
        alpha: I256::try_from(950_000_000_000_000_000u128).unwrap(),
        ..g2_params
    };
    let g3_bal = [b, b, b];
    let g3_scale = [WAD, WAD, WAD];
    let three_clp_view = GyroPoolView {
        flavor: GyroFlavor::Gyro3,
        balances: &g3_bal,
        scaling_factors: &g3_scale,
        swap_fee_wad: 1_000_000_000_000_000,
        params: g3_params,
    };
    for i in 0..3 {
        for j in 0..3 {
            if i == j {
                continue;
            }
            let q = quote_gyro_exact_in(&three_clp_view, i, j, dx_big).unwrap();
            assert!(q.amount_out > uni_cmp.amount_out);
            let mut next = g3_bal;
            *next.get_mut(i).unwrap() = q.new_balance_in;
            *next.get_mut(j).unwrap() = q.new_balance_out;
            let rev = quote_gyro_exact_in(
                &GyroPoolView {
                    balances: &next,
                    ..three_clp_view
                },
                j,
                i,
                q.amount_out,
            )
            .unwrap();
            assert!(rev.amount_out <= dx_big);
        }
    }

    // 3. GyroE (E-CLP) 45-degree rotated stablecoin ellipse + asymmetric LST/ETH ellipse.
    let c45 = I256::try_from(707_106_781_186_547_524u128).unwrap();
    let eclp_stable = derive_eclp_params(
        c45,
        c45,
        I256::try_from(990_000_000_000_000_000u128).unwrap(),
        I256::try_from(1_010_000_000_000_000_000u128).unwrap(),
        I256::try_from(4_000_000_000_000_000_000u128).unwrap(),
    )
    .unwrap();
    let eclp_view = GyroPoolView {
        flavor: GyroFlavor::GyroE,
        balances: &g2_bal,
        scaling_factors: &g2_scale,
        swap_fee_wad: 500_000_000_000_000, // 5 bps
        params: eclp_stable,
    };
    let eclp_small = quote_gyro_exact_in(&eclp_view, 0, 1, dx_small).unwrap();
    let eclp_big = quote_gyro_exact_in(&eclp_view, 0, 1, dx_big).unwrap();
    assert!(eclp_big.amount_out > eclp_small.amount_out);
    assert!(
        eclp_big.amount_out > uni_cmp.amount_out,
        "rotated stablecoin GyroE must beat UniV2 near peg"
    );
    let eclp_post = [eclp_big.new_balance_in, eclp_big.new_balance_out];
    let eclp_rev = quote_gyro_exact_in(
        &GyroPoolView {
            balances: &eclp_post,
            ..eclp_view
        },
        1,
        0,
        eclp_big.amount_out,
    )
    .unwrap();
    assert!(eclp_rev.amount_out <= dx_big);

    // Asymmetric LST/ETH ellipse (price ~ 1.15, c=0.6, s=0.8, alpha=1.05, beta=1.25, lambda=2).
    let eclp_lst = derive_eclp_params(
        I256::try_from(600_000_000_000_000_000u128).unwrap(),
        I256::try_from(800_000_000_000_000_000u128).unwrap(),
        I256::try_from(1_050_000_000_000_000_000u128).unwrap(),
        I256::try_from(1_250_000_000_000_000_000u128).unwrap(),
        I256::try_from(2_000_000_000_000_000_000u128).unwrap(),
    )
    .unwrap();
    let lst_view = GyroPoolView {
        params: eclp_lst,
        ..eclp_view
    };
    let q_lst_01 = quote_gyro_exact_in(&lst_view, 0, 1, dx_small).unwrap();
    let lst_post_01 = [q_lst_01.new_balance_in, q_lst_01.new_balance_out];
    let q_lst_back = quote_gyro_exact_in(
        &GyroPoolView {
            balances: &lst_post_01,
            ..lst_view
        },
        1,
        0,
        q_lst_01.amount_out,
    )
    .unwrap();
    assert!(q_lst_back.amount_out <= dx_small);
}

// ================================================================================================
// 4. Discrete Bin (Liquidity Book v2.1/v2.2, Maverick v1/v2, PancakeSwap Infinity Bin)
// ================================================================================================

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers Liquidity Book v2.1/v2.2, Maverick v1/v2 asymmetric fees, and PancakeSwap Infinity Bin"
)]
fn discrete_bin_liquidity_book_maverick_and_pancake_infinity() {
    // 1. LB price math: P(LB_ID_OFFSET) == 2^128, strictly ascending with id.
    let p_mid = lb_price_from_id_x128(LB_ID_OFFSET, 15).unwrap();
    assert_eq!(p_mid, Q128);
    let p_down = lb_price_from_id_x128(LB_ID_OFFSET - 1, 15).unwrap();
    let p_up = lb_price_from_id_x128(LB_ID_OFFSET + 1, 15).unwrap();
    assert!(p_down < p_mid && p_mid < p_up);

    // Dynamic volatility fee grows with volatility accumulator.
    let fee_quiet = lb_total_fee_wad(5_000, 15, 40_000, 0, 0);
    let fee_volatile = lb_total_fee_wad(5_000, 15, 40_000, 200_000, 0);
    assert!(fee_volatile > fee_quiet);

    // 2. Multi-bin Liquidity Book swap (ZeroForOne crosses downward, OneForZero crosses upward).
    let bin_ids = [
        LB_ID_OFFSET - 2,
        LB_ID_OFFSET - 1,
        LB_ID_OFFSET,
        LB_ID_OFFSET + 1,
        LB_ID_OFFSET + 2,
    ];
    let lb_res_x = [
        0u128,
        0,
        50_000_000_000_000_000_000,
        100_000_000_000_000_000_000,
        100_000_000_000_000_000_000,
    ];
    let lb_res_y = [
        100_000_000_000_000_000_000u128,
        100_000_000_000_000_000_000,
        50_000_000_000_000_000_000,
        0,
        0,
    ];

    let lb_view = DiscreteBinPoolView {
        flavor: BinFlavor::LiquidityBook,
        active_id: LB_ID_OFFSET,
        bin_step: 20, // 0.20% per bin
        base_factor: 5_000,
        var_fee_ctl: 40_000,
        vol_accum: 0,
        lb_volatility: None,
        fee_a_in_ppm: 0,
        fee_b_in_ppm: 0,
        bin_ids: &bin_ids,
        reserve_x: &lb_res_x,
        reserve_y: &lb_res_y,
    };

    // Selling 120 X consumes active bin (50 Y) + bin-1 (70 Y) -> crosses 1 bin!
    let dx = U256::from(120u64) * WAD;
    let q_zfo = quote_discrete_bin_exact_in(&lb_view, None, SwapDirection::ZeroForOne, dx).unwrap();
    assert_eq!(q_zfo.crossed_bins, 1);
    assert_eq!(q_zfo.post_state.active_id, LB_ID_OFFSET - 1);
    assert!(q_zfo.post_state.vol_accum > 0);
    assert!(q_zfo.amount_out > U256::from(115u64) * WAD);
    assert!(q_zfo.amount_out < dx);

    // Round-trip using overlay state from first swap -> strictly <= dx!
    let q_rev = quote_discrete_bin_exact_in(
        &lb_view,
        Some(&q_zfo.post_state),
        SwapDirection::OneForZero,
        q_zfo.amount_out,
    )
    .unwrap();
    assert!(q_rev.amount_out <= dx);

    // Exceeding all hydrated bin liquidity MUST fail closed with TickWindowExhausted!
    let err = quote_discrete_bin_exact_in(
        &lb_view,
        None,
        SwapDirection::ZeroForOne,
        U256::from(500u64) * WAD,
    )
    .unwrap_err();
    assert!(matches!(err, ProtocolError::TickWindowExhausted { .. }));

    // 3. Maverick v1/v2 asymmetric directional fees (fee_a_in_ppm != fee_b_in_ppm).
    let mav_ids = [-10i32, 0, 10];
    let mav_res_x = [
        0u128,
        100_000_000_000_000_000_000,
        100_000_000_000_000_000_000,
    ];
    let mav_res_y = [
        100_000_000_000_000_000_000u128,
        100_000_000_000_000_000_000,
        0,
    ];
    let mav_view = DiscreteBinPoolView {
        flavor: BinFlavor::MaverickV1V2,
        active_id: 0,
        bin_step: 10,
        base_factor: 0,
        var_fee_ctl: 0,
        vol_accum: 0,
        lb_volatility: None,
        fee_a_in_ppm: 1_000, // 0.1%
        fee_b_in_ppm: 5_000, // 0.5%
        bin_ids: &mav_ids,
        reserve_x: &mav_res_x,
        reserve_y: &mav_res_y,
    };
    let dx_m = U256::from(10u64) * WAD;
    let quote_zero_in =
        quote_discrete_bin_exact_in(&mav_view, None, SwapDirection::ZeroForOne, dx_m).unwrap();
    let quote_one_in =
        quote_discrete_bin_exact_in(&mav_view, None, SwapDirection::OneForZero, dx_m).unwrap();
    assert!(
        quote_zero_in.amount_out > quote_one_in.amount_out,
        "Maverick lower fee_a_in must produce higher output than fee_b_in"
    );

    // 4. PancakeSwap Infinity Bin uses LB price formula & Pancake gas profile.
    let cake_view = DiscreteBinPoolView {
        flavor: BinFlavor::PancakeInfinityBin,
        ..lb_view
    };
    let q_cake = quote_discrete_bin_exact_in(
        &cake_view,
        None,
        SwapDirection::OneForZero,
        U256::from(80u64) * WAD,
    )
    .unwrap();
    assert_eq!(q_cake.crossed_bins, 1);
    assert!(q_cake.amount_out > U256::ZERO);
}

// ================================================================================================
// 5. Proactive PMM (DODO v2 DVM/DSP & WOOFi v2 sPMM)
// ================================================================================================

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers DODO v2 all three R states + k=0/k=1 parity + WOOFi v2 sPMM max_gamma guard"
)]
fn pmm_dodo_all_three_r_states_and_woofi_spmm_max_gamma_guard() {
    let base_view = ProactivePmmView {
        flavor: PmmFlavor::Dodo,
        reserve0: U256::from(1_000u64) * WAD,     // 1,000 ETH
        reserve1: U256::from(3_000_000u64) * WAD, // 3,000,000 USDC (18-dec normalized)
        guide_price_e18: U256::from(3_000u64) * WAD,
        k_e18: U256::from(500_000_000_000_000_000u64), // k = 0.5
        b0: U256::from(1_000u64) * WAD,
        q0: U256::from(3_000_000u64) * WAD,
        r_state: DODO_R_ONE,
        lp_fee_e18: 1_000_000_000_000_000, // 0.1%
        mt_fee_e18: 0,
        spread_e18: 0,
        coeff_e18: 0,
        max_gamma_e18: 0,
        woofi: None,
    };

    // k = 0 exact flat-price reference parity: sell 10 ETH @ $3,000 with 0.1% fee -> 29,970.
    let flat_view = ProactivePmmView {
        k_e18: U256::ZERO,
        ..base_view
    };
    let q_flat = quote_pmm_exact_in(
        &flat_view,
        SwapDirection::ZeroForOne,
        U256::from(10u64) * WAD,
    )
    .unwrap();
    assert_eq!(q_flat.amount_out, U256::from(29_970u64) * WAD);

    // k = 1e18 matches constant-product: Q - ceil(Q0^2 * Q / (Q0^2 + u * Q)) where u = dx * i.
    let cp_view = ProactivePmmView {
        k_e18: WAD,
        lp_fee_e18: 0,
        ..base_view
    };
    let dx_10 = U256::from(10u64) * WAD;
    let q_cp = quote_pmm_exact_in(&cp_view, SwapDirection::ZeroForOne, dx_10).unwrap();
    let uni_0fee = quote_exact_in_ppm(cp_view.reserve0, cp_view.reserve1, dx_10, 0).unwrap();
    // Both compute floor(Q * u / (Q + u)) up to 1 wei rounding!
    let diff = q_cp.amount_out.abs_diff(uni_0fee.amount_out);
    assert!(
        diff <= U256::from(1u64),
        "k=1 DODO must match UniV2 within 1 wei (diff={diff})"
    );

    // R = ONE -> sellBase transitions to BELOW_ONE; reverse trade restores/never profits!
    let q1 = quote_pmm_exact_in(
        &base_view,
        SwapDirection::ZeroForOne,
        U256::from(50u64) * WAD,
    )
    .unwrap();
    assert_eq!(q1.new_r_state, DODO_R_BELOW_ONE);
    let post_below = ProactivePmmView {
        reserve0: q1.new_reserve0,
        reserve1: q1.new_reserve1,
        r_state: q1.new_r_state,
        ..base_view
    };
    let q1_rev = quote_pmm_exact_in(&post_below, SwapDirection::OneForZero, q1.amount_out).unwrap();
    assert!(q1_rev.amount_out <= U256::from(50u64) * WAD);

    // R = ABOVE_ONE crossing back through ONE into BELOW_ONE!
    let above_view = ProactivePmmView {
        reserve0: U256::from(900u64) * WAD,
        reserve1: U256::from(3_350_000u64) * WAD,
        r_state: DODO_R_ABOVE_ONE,
        ..base_view
    };
    // Partial move staying ABOVE_ONE (pay 40 < 100 needed to reach B0=1000).
    let q_partial = quote_pmm_exact_in(
        &above_view,
        SwapDirection::ZeroForOne,
        U256::from(40u64) * WAD,
    )
    .unwrap();
    assert_eq!(q_partial.new_r_state, DODO_R_ABOVE_ONE);
    // Exact move to R = ONE (pay 100).
    let q_exact = quote_pmm_exact_in(
        &above_view,
        SwapDirection::ZeroForOne,
        U256::from(100u64) * WAD,
    )
    .unwrap();
    assert_eq!(q_exact.new_r_state, DODO_R_ONE);
    // Large move crossing ABOVE_ONE -> ONE -> BELOW_ONE (pay 200).
    let q_cross = quote_pmm_exact_in(
        &above_view,
        SwapDirection::ZeroForOne,
        U256::from(200u64) * WAD,
    )
    .unwrap();
    assert_eq!(q_cross.new_r_state, DODO_R_BELOW_ONE);
    assert!(q_cross.amount_out > q_exact.amount_out && q_exact.amount_out > q_partial.amount_out);

    // WOOFi v2 sPMM: spread + linear impact gamma + strict max_gamma fail-closed guard.
    let woofi = ProactivePmmView {
        flavor: PmmFlavor::WooFiSpmm,
        reserve0: U256::from(500u64) * WAD,       // 500 ETH
        reserve1: U256::from(1_500_000u64) * WAD, // 1.5M USDC (18-dec)
        guide_price_e18: U256::from(3_000u64) * WAD,
        k_e18: U256::ZERO,
        b0: U256::ZERO,
        q0: U256::ZERO,
        r_state: 0,
        lp_fee_e18: 250_000_000_000_000, // 2.5 bps
        mt_fee_e18: 0,
        spread_e18: 1_000_000_000_000_000,      // 10 bps spread
        coeff_e18: 1_000_000_000_000,           // 1e-6 per quote unit
        max_gamma_e18: 100_000_000_000_000_000, // 10% max gamma cap
        woofi: None,
    };
    let q_woo =
        quote_pmm_exact_in(&woofi, SwapDirection::ZeroForOne, U256::from(5u64) * WAD).unwrap();
    assert!(q_woo.amount_out > U256::from(14_500u64) * WAD);
    assert!(q_woo.amount_out < U256::from(15_000u64) * WAD);
    // Reverse trade strictly <= input.
    let woo_post = ProactivePmmView {
        reserve0: q_woo.new_reserve0,
        reserve1: q_woo.new_reserve1,
        ..woofi
    };
    let q_woo_rev =
        quote_pmm_exact_in(&woo_post, SwapDirection::OneForZero, q_woo.amount_out).unwrap();
    assert!(q_woo_rev.amount_out <= U256::from(5u64) * WAD);

    // Oversized trade pushes gamma > max_gamma_e18 -> MUST fail closed!
    let err_gamma =
        quote_pmm_exact_in(&woofi, SwapDirection::ZeroForOne, U256::from(50u64) * WAD).unwrap_err();
    assert!(matches!(
        err_gamma,
        ProtocolError::InsufficientLiquidity { .. }
    ));
}

// ================================================================================================
// 6. Shifted / Virtual-Reserve CP (Fluid DEX, Kyber DMM, SmarDex, Bancor v3, Carbon DeFi)
// ================================================================================================

#[test]
fn shifted_cp_all_flavors_real_reserve_cap_and_asymmetric_fees() {
    let real = U256::from(100_000u64) * WAD;
    let virt = U256::from(900_000u64) * WAD; // 10x virtual depth -> sharp cap at real reserve!

    for flavor in [
        ShiftedFlavor::KyberDmm,
        ShiftedFlavor::SmardexFictitious,
        ShiftedFlavor::BancorV3,
    ] {
        let view = ShiftedCpPoolView {
            flavor,
            real_r0: real,
            real_r1: real,
            virtual_r0: virt,
            virtual_r1: virt,
            fee_ppm_01: 1_000, // 0.1%
            fee_ppm_10: 4_000, // 0.4%
            strategy_id: U256::from(1),
            max_out_0: U256::ZERO,
            max_out_1: U256::ZERO,
        };
        let dx = U256::from(10_000u64) * WAD;
        let q01 = quote_shifted_cp_exact_in(&view, SwapDirection::ZeroForOne, dx).unwrap();
        let q10 = quote_shifted_cp_exact_in(&view, SwapDirection::OneForZero, dx).unwrap();
        // Asymmetric directional fees strictly respected.
        assert!(q01.amount_out > q10.amount_out);
        // Beats plain UniV2 on real reserves due to virtual concentration.
        let plain = quote_exact_in_ppm(real, real, dx, 1_000).unwrap();
        assert!(q01.amount_out > plain.amount_out);
        // Effective invariant (real + virtual) strictly conserved.
        let k_pre = (real + virt) * (real + virt);
        let k_post = (q01.new_real_r0 + virt) * (q01.new_real_r1 + virt);
        assert!(k_post >= k_pre);
        // Round-trip non-profit.
        let post = ShiftedCpPoolView {
            real_r0: q01.new_real_r0,
            real_r1: q01.new_real_r1,
            ..view
        };
        let rev =
            quote_shifted_cp_exact_in(&post, SwapDirection::OneForZero, q01.amount_out).unwrap();
        assert!(rev.amount_out <= dx);

        // Real-reserve cap MUST fail closed when effective curve would output >= real_r1!
        let drain_err = quote_shifted_cp_exact_in(
            &view,
            SwapDirection::ZeroForOne,
            U256::from(150_000u64) * WAD,
        )
        .unwrap_err();
        assert!(matches!(
            drain_err,
            ProtocolError::InsufficientLiquidity { .. }
        ));
    }
}

// ================================================================================================
// 7. All 6 Extended Existing Curve Kernel Flavors
// ================================================================================================

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers all 6 extended kernel flavors (UniV2, CLMM, UniV4, CurveNg, Balancer, Erc4626)"
)]
fn extended_existing_kernels_flavors_and_parity() {
    let r = U256::from(1_000_000u64) * WAD;
    let dx = U256::from(10_000u64) * WAD;

    // 1. UniV2: Camelot asymmetric fee + Fraxswap TWAMM virtual offsets.
    let q_cam_01 = quote_univ2_with_flavor(
        r,
        r,
        SwapDirection::ZeroForOne,
        dx,
        1_000,
        5_000,
        UniV2Flavor::AsymmetricFee,
        0,
        0,
    )
    .unwrap();
    let q_cam_10 = quote_univ2_with_flavor(
        r,
        r,
        SwapDirection::OneForZero,
        dx,
        1_000,
        5_000,
        UniV2Flavor::AsymmetricFee,
        0,
        0,
    )
    .unwrap();
    assert!(q_cam_01.amount_out > q_cam_10.amount_out);

    let twamm_off = 50_000_000_000_000_000_000_000i128; // +50k on r0, -50k on r1
    let q_twamm = quote_univ2_with_flavor(
        r,
        r,
        SwapDirection::ZeroForOne,
        dx,
        3_000,
        3_000,
        UniV2Flavor::FraxswapTwamm,
        twamm_off,
        -twamm_off,
    )
    .unwrap();
    let q_shifted_direct = quote_exact_in_ppm(
        r + U256::from(twamm_off.unsigned_abs()),
        r - U256::from(twamm_off.unsigned_abs()),
        dx,
        3_000,
    )
    .unwrap();
    assert_eq!(q_twamm.amount_out, q_shifted_direct.amount_out);

    // 2. CLMM: Algebra directional fee, Ambient full-range L_amb, Ekubo Q128.128!
    let ticks = [-200i32, 200];
    let liq_net = [500_000_000_000_000_000i128, -500_000_000_000_000_000];
    let clmm_base = ClmmPoolView {
        sqrt_price_x96: get_sqrt_ratio_at_tick(0).unwrap(),
        tick: 0,
        liquidity: 500_000_000_000_000_000u128,
        fee_ppm: 500,
        tick_spacing: 10,
        ticks: &ticks,
        liquidity_net: &liq_net,
    };
    let dx_cl = U256::from(1_000_000_000_000_000u64);
    let q_alg_01 = quote_clmm_with_flavor(
        &clmm_base,
        ClmmFlavor::AlgebraDynFee,
        2_500,
        0,
        SwapDirection::ZeroForOne,
        dx_cl,
    )
    .unwrap();
    let q_alg_10 = quote_clmm_with_flavor(
        &clmm_base,
        ClmmFlavor::AlgebraDynFee,
        2_500,
        0,
        SwapDirection::OneForZero,
        dx_cl,
    )
    .unwrap();
    assert!(
        q_alg_01.amount_out > q_alg_10.amount_out,
        "Algebra directional fee_otz (2500 ppm) must reduce OneForZero output vs fee_zto (500 ppm)"
    );

    // Ambient pure full-range (empty ticks, non-zero ambient_liq) succeeds & strips ambient_liq
    // from post_state.liquidity so overlay replay never double-counts!
    let amb_empty = ClmmPoolView {
        liquidity: 0,
        ticks: &[],
        liquidity_net: &[],
        ..clmm_base
    };
    let amb_l = 1_000_000_000_000_000_000u128;
    let q_amb = quote_clmm_with_flavor(
        &amb_empty,
        ClmmFlavor::AmbientL,
        500,
        amb_l,
        SwapDirection::ZeroForOne,
        dx_cl,
    )
    .unwrap();
    assert!(q_amb.amount_out > U256::ZERO);
    assert_eq!(q_amb.post_state.liquidity, 0);

    // Ekubo Q128.128 tick math roundtrip + swap!
    assert_eq!(get_ekubo_sqrt_ratio_at_tick(0).unwrap(), Q128);
    assert_eq!(
        get_ekubo_sqrt_ratio_at_tick(MIN_EKUBO_TICK).unwrap(),
        MIN_EKUBO_SQRT_RATIO
    );
    assert_eq!(
        get_ekubo_sqrt_ratio_at_tick(MAX_EKUBO_TICK).unwrap(),
        MAX_EKUBO_SQRT_RATIO
    );
    for t in [
        MIN_EKUBO_TICK,
        -10_000_000,
        -100_000,
        -1,
        0,
        1,
        100_000,
        10_000_000,
        MAX_EKUBO_TICK,
    ] {
        let sq = get_ekubo_sqrt_ratio_at_tick(t).unwrap();
        let rt = get_ekubo_tick_at_sqrt_ratio(sq).unwrap();
        assert!((rt - t).abs() <= 1, "Ekubo tick roundtrip at {t}: got {rt}");
    }
    let ek_ticks = [-500_000i32, 500_000];
    let ek_liq = [1_000_000_000_000_000_000i128, -1_000_000_000_000_000_000];
    let ek_view = ClmmPoolView {
        sqrt_price_x96: Q128, // Q128.128 ratio
        tick: 0,
        liquidity: 1_000_000_000_000_000_000u128,
        fee_ppm: 500,
        tick_spacing: 1_000,
        ticks: &ek_ticks,
        liquidity_net: &ek_liq,
    };
    let native_fee = 9_223_372_036_854_776;
    let q_ek =
        quote_ekubo_exact_in(&ek_view, native_fee, SwapDirection::ZeroForOne, dx_cl).unwrap();
    assert!(q_ek.amount_out > U256::ZERO);
    assert!(q_ek.post_state.sqrt_price_x96 < Q128);
    let q_ek_rev = quote_ekubo_exact_in(
        &ClmmPoolView {
            sqrt_price_x96: q_ek.post_state.sqrt_price_x96,
            tick: q_ek.post_state.tick,
            liquidity: q_ek.post_state.liquidity,
            ..ek_view
        },
        native_fee,
        SwapDirection::OneForZero,
        q_ek.amount_out,
    )
    .unwrap();
    assert!(q_ek_rev.amount_out <= dx_cl);

    // 3. UniV4 allowlisted dynamic fee + PancakeInfinityCl variant.
    let v4_key = UniV4PoolKey {
        currency0: AddressBytes::from(Address::repeat_byte(0x01)),
        currency1: AddressBytes::from(Address::repeat_byte(0x02)),
        fee: DYNAMIC_FEE_FLAG,
        tick_spacing: 10,
        hooks: AddressBytes::from(Address::repeat_byte(0x88)),
    };
    let q_v4_dyn = quote_univ4_with_variant(
        &v4_key,
        HookPolicy::AllowlistedDeterministic(1),
        SingletonVariant::PancakeInfinityCl,
        3_000,
        &clmm_base,
        SwapDirection::ZeroForOne,
        dx_cl,
    )
    .unwrap();
    assert!(q_v4_dyn.amount_out > U256::ZERO);
    assert!(matches!(
        quote_univ4_with_variant(
            &v4_key,
            HookPolicy::SimulationBounded,
            SingletonVariant::UniV4,
            3_000,
            &clmm_base,
            SwapDirection::ZeroForOne,
            dx_cl,
        ),
        Err(ProtocolError::HookRequiresSimulation { .. })
    ));

    // 4. CurveNg: V1Plain (a_precision=1 vs 100), StableNg off-peg dyn fee, MetaPool base_vp.
    let c_bal = [
        U256::from(10_000_000u64) * WAD,
        U256::from(1_000_000u64) * WAD,
    ]; // imbalanced!
    let c_rates = [WAD, WAD];
    let c_v1_prec1 = CurveNgPoolView {
        balances: &c_bal,
        stored_rates: &c_rates,
        initial_a: 100,
        future_a: 100,
        initial_a_time: 0,
        future_a_time: 0,
        fee: 4_000_000,                        // 4 bps
        offpeg_fee_multiplier: 20_000_000_000, // 2x multiplier (ignored in V1Plain!)
        admin_fee: 5_000_000_000,
        now_timestamp: 1_750_000_000,
    };
    let c_v1_prec100 = CurveNgPoolView {
        initial_a: 10_000,
        future_a: 10_000,
        ..c_v1_prec1
    };
    let dx_c = U256::from(100_000u64) * WAD;
    let q_v1_1 =
        quote_curve_with_flavor(&c_v1_prec1, CurveStableFlavor::V1Plain, 1, None, 0, 1, dx_c)
            .unwrap();
    let q_v1_100 = quote_curve_with_flavor(
        &c_v1_prec100,
        CurveStableFlavor::V1Plain,
        100,
        None,
        0,
        1,
        dx_c,
    )
    .unwrap();
    assert_eq!(
        q_v1_1.amount_out, q_v1_100.amount_out,
        "V1Plain A=100 (prec=1) == A=10000 (prec=100)"
    );

    let q_ng = quote_curve_with_flavor(
        &c_v1_prec100,
        CurveStableFlavor::StableNg,
        100,
        None,
        0,
        1,
        dx_c,
    )
    .unwrap();
    assert!(
        q_ng.fee_paid > q_v1_100.fee_paid,
        "StableNg offpeg_fee_multiplier must charge higher fee off-peg than V1Plain static fee"
    );

    // MetaPool base_virtual_price = 1.05e18 scales coin 1 rate up by 5%.
    let q_meta = quote_curve_with_flavor(
        &c_v1_prec100,
        CurveStableFlavor::MetaPool,
        100,
        Some(U256::from(1_050_000_000_000_000_000u128)),
        0,
        1,
        dx_c,
    )
    .unwrap();
    assert!(q_meta.amount_out < q_ng.amount_out);

    // 5. Balancer: amp_precision=1000 parity, Weighted 0-fee (CoW AMM), StableSurge, ReClamm!
    let bal_eq = [
        U256::from(1_000_000u64) * WAD,
        U256::from(1_000_000u64) * WAD,
    ];
    let bal_imbal = [U256::from(1_500_000u64) * WAD, U256::from(500_000u64) * WAD];
    let bal_scales = [WAD, WAD];
    let bal_w = [
        U256::from(500_000_000_000_000_000u128),
        U256::from(500_000_000_000_000_000u128),
    ];

    let q_b_1000 = quote_balancer_with_flavor(
        &BalancerExtendedView {
            flavor: BalancerFlavor::Stable,
            balances: &bal_eq,
            weights_wad: &[],
            scaling_factors: &bal_scales,
            amplification: 200 * BALANCER_AMP_PRECISION,
            amp_precision: BALANCER_AMP_PRECISION,
            swap_fee_wad: 400_000_000_000_000,
            max_surge_fee_wad: 0,
            surge_threshold_wad: 0,
            virtual_balance_0: U256::ZERO,
            virtual_balance_1: U256::ZERO,
        },
        0,
        1,
        dx,
    )
    .unwrap();
    let q_b_100 = quote_balancer_with_flavor(
        &BalancerExtendedView {
            flavor: BalancerFlavor::Stable,
            balances: &bal_eq,
            weights_wad: &[],
            scaling_factors: &bal_scales,
            amplification: 200 * 100,
            amp_precision: 100,
            swap_fee_wad: 400_000_000_000_000,
            max_surge_fee_wad: 0,
            surge_threshold_wad: 0,
            virtual_balance_0: U256::ZERO,
            virtual_balance_1: U256::ZERO,
        },
        0,
        1,
        dx,
    )
    .unwrap();
    assert_eq!(
        q_b_1000.amount_out, q_b_100.amount_out,
        "Balancer amp_precision=1000 must match equivalent A/100"
    );

    // StableSurge: pushing FURTHER off-peg (0->1 on [1.5M, 0.5M]) triggers surge fee;
    // rebalancing TOWARD peg (1->0) pays static fee only!
    let surge_view = BalancerExtendedView {
        flavor: BalancerFlavor::StableSurge,
        balances: &bal_imbal,
        weights_wad: &[],
        scaling_factors: &bal_scales,
        amplification: 200 * BALANCER_AMP_PRECISION,
        amp_precision: BALANCER_AMP_PRECISION,
        swap_fee_wad: 1_000_000_000_000_000,        // 0.1% static
        max_surge_fee_wad: 500_000_000_000_000_000, // 50% max surge
        surge_threshold_wad: 100_000_000_000_000_000, // 10% threshold
        virtual_balance_0: U256::ZERO,
        virtual_balance_1: U256::ZERO,
    };
    let q_surge_worse = quote_balancer_with_flavor(&surge_view, 0, 1, dx).unwrap();
    let q_surge_rebal = quote_balancer_with_flavor(&surge_view, 1, 0, dx).unwrap();
    assert!(
        q_surge_worse.fee_paid > q_surge_rebal.fee_paid * U256::from(10u64),
        "StableSurge must charge dramatic surge fee pushing off-peg, static fee when rebalancing"
    );

    // Weighted 0-fee (CoW AMM) succeeds with fee_paid == 0.
    let q_cow = quote_balancer_with_flavor(
        &BalancerExtendedView {
            flavor: BalancerFlavor::Weighted,
            balances: &bal_eq,
            weights_wad: &bal_w,
            scaling_factors: &bal_scales,
            amplification: 0,
            amp_precision: 1,
            swap_fee_wad: 0,
            max_surge_fee_wad: 0,
            surge_threshold_wad: 0,
            virtual_balance_0: U256::ZERO,
            virtual_balance_1: U256::ZERO,
        },
        0,
        1,
        dx,
    )
    .unwrap();
    assert_eq!(q_cow.fee_paid, U256::ZERO);
    assert!(q_cow.amount_out > U256::ZERO);

    // ReClamm virtual balances beat UniV2 on real balances & cap output at real reserve.
    let q_reclamm = quote_balancer_with_flavor(
        &BalancerExtendedView {
            flavor: BalancerFlavor::ReClamm,
            balances: &bal_eq,
            weights_wad: &[],
            scaling_factors: &bal_scales,
            amplification: 0,
            amp_precision: 1,
            swap_fee_wad: 1_000_000_000_000_000,
            max_surge_fee_wad: 0,
            surge_threshold_wad: 0,
            virtual_balance_0: U256::from(4_000_000u64) * WAD,
            virtual_balance_1: U256::from(4_000_000u64) * WAD,
        },
        0,
        1,
        dx,
    )
    .unwrap();
    assert!(
        q_reclamm.amount_out
            > quote_exact_in_ppm(bal_eq[0], bal_eq[1], dx, 1_000)
                .unwrap()
                .amount_out
    );

    // 6. ERC-4626 wrapper modes: OneWayMintOnly fails closed on Redeem; LinearRate preserves ratio!
    let vault = Erc4626EdgeState {
        total_assets: U256::from(1_200_000u64) * WAD,
        total_supply: U256::from(1_000_000u64) * WAD, // 1.2x rate
        max_deposit: U256::from(500_000u64) * WAD,
        max_redeem: U256::from(500_000u64) * WAD,
        entry_fee_bps: 0,
        exit_fee_bps: 0,
        pause_state: VaultPauseState::Active,
    };
    let q_oneway_dep = quote_erc4626_with_mode(
        &vault,
        WrapperMode::OneWayMintOnly,
        VaultDirection::Deposit,
        U256::from(120u64) * WAD,
    )
    .unwrap();
    assert_eq!(q_oneway_dep.amount_out, U256::from(100u64) * WAD);
    assert!(matches!(
        quote_erc4626_with_mode(
            &vault,
            WrapperMode::OneWayMintOnly,
            VaultDirection::Redeem,
            U256::from(100u64) * WAD,
        ),
        Err(ProtocolError::InvalidParameters(_))
    ));
    let q_lin = quote_erc4626_with_mode(
        &vault,
        WrapperMode::LinearRate,
        VaultDirection::Redeem,
        U256::from(100u64) * WAD,
    )
    .unwrap();
    assert_eq!(q_lin.amount_out, U256::from(120u64) * WAD);
    assert_eq!(q_lin.post_state.total_assets, vault.total_assets);
    assert_eq!(q_lin.post_state.total_supply, vault.total_supply);
    assert_eq!(
        q_lin.post_state.max_redeem,
        vault.max_redeem - U256::from(100u64) * WAD
    );
    let q_cvx = quote_erc4626_with_mode(
        &vault,
        WrapperMode::ConvexCurveBooster,
        VaultDirection::Deposit,
        U256::from(120u64) * WAD,
    )
    .unwrap();
    assert_eq!(q_cvx.amount_out, U256::from(100u64) * WAD);
}

// ================================================================================================
// 8. Unified 14-Family PoolSnapshot + PoolOverlay + apply_pool_swap + Spot Rate + VenueMeta Gas
// ================================================================================================

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "builds a complete 14-family PoolSnapshot covering every PoolKindTag and verifies overlay/apply/gas parity"
)]
fn unified_14_family_snapshot_overlay_apply_spot_rate_and_venue_meta_gas() {
    let t0 = TokenId(0);
    let t1 = TokenId(1);
    let now = 1_750_000_000u64;
    let tokens = vec![
        TokenMeta {
            address: AddressBytes::from(Address::repeat_byte(0x10)),
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
        },
        TokenMeta {
            address: AddressBytes::from(Address::repeat_byte(0x20)),
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
        },
    ];
    let active =
        PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);

    // One pool for EVERY SINGLE ONE of the 14 PoolKindTag partitions!
    let all_kinds = PoolKindTag::ALL;
    assert_eq!(all_kinds.len(), 14);
    let pair = [t0, t1];
    let pool_tokens: Vec<&[TokenId]> = vec![&pair[..]; all_kinds.len()];
    let locators: Vec<PoolLocator> = all_kinds
        .iter()
        .map(|&tag| PoolLocator {
            protocol_tag: tag,
            flags: active,
            row_index: 0,
        })
        .collect();
    let csr = PoolGraphCsr::build(2, &pool_tokens, locators).unwrap();
    let bitmaps = PoolBitmaps::from_csr(&csr);
    let mut snap = PoolSnapshot::new(
        PoolSnapshotHeader {
            chain_id: 8453,
            block_number: 65_000_000,
            block_hash: B256Bytes::from(B256::repeat_byte(0x01)),
            parent_hash: B256Bytes::from(B256::repeat_byte(0x02)),
            state_root: B256Bytes::from(B256::repeat_byte(0x03)),
            timestamp: now,
        },
        tokens,
        csr,
        bitmaps,
    );

    let r_big = 1_000_000u128 * 1_000_000_000_000_000_000u128; // 1M WAD
    let r_big_u = U256::from(r_big);

    // 0: UniV2 (Fraxswap TWAMM flavor)
    snap.uni_v2.pool_ids.push(PoolId(0));
    snap.uni_v2
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x30)));
    snap.uni_v2.reserve0.push(r_big);
    snap.uni_v2.reserve1.push(r_big);
    snap.uni_v2.fee_bps.push(30);
    snap.uni_v2.gas_overhead.push(110_000);
    snap.uni_v2.fee_ppm_01.push(3_000);
    snap.uni_v2.fee_ppm_10.push(3_000);
    snap.uni_v2.flavor.push(UniV2Flavor::FraxswapTwamm);
    snap.uni_v2
        .twamm_virtual_offset0
        .push(10_000_000_000_000_000_000_000);
    snap.uni_v2
        .twamm_virtual_offset1
        .push(-10_000_000_000_000_000_000_000);

    // 1: AeroV2
    snap.aero_v2.pool_ids.push(PoolId(1));
    snap.aero_v2
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x31)));
    snap.aero_v2.reserve0.push(U256Bytes::from(r_big_u));
    snap.aero_v2.reserve1.push(U256Bytes::from(r_big_u));
    snap.aero_v2.dec0_scale.push(U256Bytes::from(WAD));
    snap.aero_v2.dec1_scale.push(U256Bytes::from(WAD));
    snap.aero_v2.curve_kind.push(SolidlyCurveKind::Stable);
    snap.aero_v2.fee_ppm.push(200);

    // 2: UniV3 (AmbientL flavor)
    let cl_liq = 50_000u128 * 1_000_000_000_000_000_000u128;
    let cl_ticks = [
        (-1000i32, i128::try_from(cl_liq).unwrap()),
        (1000i32, -i128::try_from(cl_liq).unwrap()),
    ];
    let r_v3 = snap.uni_v3.ticks.push_page(&cl_ticks).unwrap();
    snap.uni_v3.pool_ids.push(PoolId(2));
    snap.uni_v3
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x32)));
    snap.uni_v3
        .sqrt_price_x96
        .push(U256Bytes::from(get_sqrt_ratio_at_tick(0).unwrap()));
    snap.uni_v3.tick.push(0);
    snap.uni_v3.liquidity.push(cl_liq);
    snap.uni_v3.fee_ppm.push(500);
    snap.uni_v3.tick_spacing.push(10);
    snap.uni_v3.tick_page_range.push(r_v3);
    snap.uni_v3
        .hydrated_word_bounds
        .push(TickWordCoverage::None);
    snap.uni_v3.flavor.push(ClmmFlavor::AmbientL);
    snap.uni_v3
        .ambient_liq
        .push(25_000u128 * 1_000_000_000_000_000_000u128);

    // 3: AeroCl
    let r_acl = snap.aero_cl.ticks.push_page(&cl_ticks).unwrap();
    snap.aero_cl.pool_ids.push(PoolId(3));
    snap.aero_cl
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x33)));
    snap.aero_cl
        .sqrt_price_x96
        .push(U256Bytes::from(get_sqrt_ratio_at_tick(0).unwrap()));
    snap.aero_cl.tick.push(0);
    snap.aero_cl.liquidity.push(cl_liq);
    snap.aero_cl.fee_ppm.push(500);
    snap.aero_cl.tick_spacing.push(10);
    snap.aero_cl.tick_page_range.push(r_acl);
    snap.aero_cl
        .hydrated_word_bounds
        .push(TickWordCoverage::None);

    // 4: UniV4
    let r_v4 = snap.uni_v4.clmm.ticks.push_page(&cl_ticks).unwrap();
    snap.uni_v4.pool_keys.push(UniV4PoolKey {
        currency0: AddressBytes::from(Address::repeat_byte(0x10)),
        currency1: AddressBytes::from(Address::repeat_byte(0x20)),
        fee: 500,
        tick_spacing: 10,
        hooks: AddressBytes::from(Address::ZERO),
    });
    snap.uni_v4.hook_policy.push(HookPolicy::Hookless);
    snap.uni_v4.clmm.pool_ids.push(PoolId(4));
    snap.uni_v4
        .clmm
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x34)));
    snap.uni_v4
        .clmm
        .sqrt_price_x96
        .push(U256Bytes::from(get_sqrt_ratio_at_tick(0).unwrap()));
    snap.uni_v4.clmm.tick.push(0);
    snap.uni_v4.clmm.liquidity.push(cl_liq);
    snap.uni_v4.clmm.fee_ppm.push(500);
    snap.uni_v4.clmm.tick_spacing.push(10);
    snap.uni_v4.clmm.tick_page_range.push(r_v4);
    snap.uni_v4
        .clmm
        .hydrated_word_bounds
        .push(TickWordCoverage::None);

    // 5: CurveNg
    snap.curve_ng.pool_ids.push(PoolId(5));
    snap.curve_ng
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x35)));
    snap.curve_ng.coin_range.push(RangeU32 { start: 0, len: 2 });
    snap.curve_ng
        .balances
        .extend_from_slice(&[U256Bytes::from(r_big_u), U256Bytes::from(r_big_u)]);
    snap.curve_ng
        .stored_rates
        .extend_from_slice(&[U256Bytes::from(WAD), U256Bytes::from(WAD)]);
    snap.curve_ng.initial_a.push(20_000);
    snap.curve_ng.future_a.push(20_000);
    snap.curve_ng.initial_a_time.push(0);
    snap.curve_ng.future_a_time.push(0);
    snap.curve_ng.fee.push(4_000_000);
    snap.curve_ng.offpeg_fee_multiplier.push(20_000_000_000);
    snap.curve_ng.admin_fee.push(5_000_000_000);

    // 6: Balancer (StableSurge flavor)
    snap.balancer.pool_ids.push(PoolId(6));
    snap.balancer
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x36)));
    snap.balancer
        .token_range
        .push(RangeU32 { start: 0, len: 2 });
    snap.balancer
        .balances
        .extend_from_slice(&[U256Bytes::from(r_big_u), U256Bytes::from(r_big_u)]);
    snap.balancer
        .weights_wad
        .extend_from_slice(&[U256Bytes::from(U256::ZERO), U256Bytes::from(U256::ZERO)]);
    snap.balancer
        .scaling_factors
        .extend_from_slice(&[U256Bytes::from(WAD), U256Bytes::from(WAD)]);
    snap.balancer.swap_fee_wad.push(1_000_000_000_000_000);
    snap.balancer.amplification.push(200_000);
    snap.balancer.flavor.push(BalancerFlavor::StableSurge);
    snap.balancer.amp_precision.push(BALANCER_AMP_PRECISION);
    snap.balancer
        .max_surge_fee_wad
        .push(100_000_000_000_000_000);
    snap.balancer
        .surge_threshold_wad
        .push(50_000_000_000_000_000);

    // 7: Pendle
    snap.pendle.pool_ids.push(PoolId(7));
    snap.pendle
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x37)));
    snap.pendle
        .total_pt
        .push(1_000_000_000_000_000_000_000_000i128);
    snap.pendle
        .total_sy
        .push(1_000_000_000_000_000_000_000_000i128);
    snap.pendle
        .total_lp
        .push(1_000_000_000_000_000_000_000_000i128);
    snap.pendle.expiry.push(now + IMPLIED_RATE_TIME / 2);
    snap.pendle.scalar_root.push(50_000_000_000_000_000_000i128);
    snap.pendle
        .initial_anchor
        .push(1_050_000_000_000_000_000i128);
    snap.pendle.ln_fee_rate_root.push(10_000_000_000_000_000);
    snap.pendle
        .last_ln_implied_rate
        .push(100_000_000_000_000_000);
    snap.pendle.py_index_stored.push(U256Bytes::from(WAD));
    snap.pendle.py_index_last_updated.push(now);
    snap.pendle.reserve_fee_percent.push(80);

    // 8: Erc4626
    snap.erc4626.pool_ids.push(PoolId(8));
    snap.erc4626
        .vault_addresses
        .push(AddressBytes::from(Address::repeat_byte(0x38)));
    snap.erc4626.asset_token.push(t0);
    snap.erc4626.share_token.push(t1);
    snap.erc4626.total_assets.push(U256Bytes::from(r_big_u));
    snap.erc4626.total_supply.push(U256Bytes::from(r_big_u));
    snap.erc4626.max_deposit.push(U256Bytes::from(r_big_u));
    snap.erc4626.max_redeem.push(U256Bytes::from(r_big_u));
    snap.erc4626.entry_fee_bps.push(0);
    snap.erc4626.exit_fee_bps.push(0);
    snap.erc4626.pause_state.push(VaultPauseState::Active);
    snap.erc4626.mode.push(WrapperMode::Standard4626);
    snap.erc4626.linked_pool_id.push(NO_LINKED_POOL);
    snap.erc4626.booster_pid.push(0);

    // 9: CurveCrypto
    snap.curve_crypto.pool_ids.push(PoolId(9));
    snap.curve_crypto
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x39)));
    snap.curve_crypto.token_count.push(2);
    snap.curve_crypto
        .coin_range
        .push(RangeU32 { start: 0, len: 2 });
    snap.curve_crypto
        .balances
        .extend_from_slice(&[U256Bytes::from(r_big_u), U256Bytes::from(r_big_u)]);
    snap.curve_crypto
        .price_scale
        .extend_from_slice(&[U256Bytes::from(WAD), U256Bytes::from(WAD)]);
    snap.curve_crypto.precisions.extend_from_slice(&[
        U256Bytes::from(U256::from(1u64)),
        U256Bytes::from(U256::from(1u64)),
    ]);
    snap.curve_crypto
        .a
        .push(U256Bytes::from(U256::from(400_000u64)));
    snap.curve_crypto
        .gamma
        .push(U256Bytes::from(U256::from(145_000_000_000_000u64)));
    snap.curve_crypto
        .d
        .push(U256Bytes::from(U256::from(2_000_000u64) * WAD));
    snap.curve_crypto.mid_fee.push(26_000_000);
    snap.curve_crypto.out_fee.push(45_000_000);
    snap.curve_crypto
        .fee_gamma
        .push(U256Bytes::from(U256::from(230_000_000_000_000u64)));
    snap.curve_crypto.admin_fee.push(5_000_000_000);

    snap.curve_crypto
        .future_a_gamma_time
        .push(snap.header.timestamp + 1);

    // 10: GyroElliptic (GyroE)
    let c45 = I256::try_from(707_106_781_186_547_524u128).unwrap();
    let gp = derive_eclp_params(
        c45,
        c45,
        I256::try_from(990_000_000_000_000_000u128).unwrap(),
        I256::try_from(1_010_000_000_000_000_000u128).unwrap(),
        I256::try_from(2_000_000_000_000_000_000u128).unwrap(),
    )
    .unwrap();
    snap.gyro.pool_ids.push(PoolId(10));
    snap.gyro
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x3A)));
    snap.gyro.flavor.push(GyroFlavor::GyroE);
    snap.gyro.token_range.push(RangeU32 { start: 0, len: 2 });
    snap.gyro
        .balances
        .extend_from_slice(&[U256Bytes::from(r_big_u), U256Bytes::from(r_big_u)]);
    snap.gyro
        .scaling_factors
        .extend_from_slice(&[U256Bytes::from(WAD), U256Bytes::from(WAD)]);
    snap.gyro.swap_fee_wad.push(500_000_000_000_000);
    snap.gyro.vault_version.push(3);
    snap.gyro.v2_pool_id.push(B256Bytes::from(B256::ZERO));
    snap.gyro.c.push(I256Bytes::from(gp.c));
    snap.gyro.s.push(I256Bytes::from(gp.s));
    snap.gyro.alpha.push(I256Bytes::from(gp.alpha));
    snap.gyro.beta.push(I256Bytes::from(gp.beta));
    snap.gyro.lambda.push(I256Bytes::from(gp.lambda));
    snap.gyro.tau_alpha_x.push(I256Bytes::from(gp.tau_alpha_x));
    snap.gyro.tau_alpha_y.push(I256Bytes::from(gp.tau_alpha_y));
    snap.gyro.tau_beta_x.push(I256Bytes::from(gp.tau_beta_x));
    snap.gyro.tau_beta_y.push(I256Bytes::from(gp.tau_beta_y));
    snap.gyro.u.push(I256Bytes::from(gp.u));
    snap.gyro.v.push(I256Bytes::from(gp.v));
    snap.gyro.w.push(I256Bytes::from(gp.w));
    snap.gyro.z.push(I256Bytes::from(gp.z));
    snap.gyro.d_sq.push(I256Bytes::from(gp.d_sq));

    // 11: DiscreteBin (LiquidityBook)
    snap.discrete_bin.pool_ids.push(PoolId(11));
    snap.discrete_bin
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x3B)));
    snap.discrete_bin
        .pool_key_id
        .push(B256Bytes::from(B256::ZERO));
    snap.discrete_bin.flavor.push(BinFlavor::LiquidityBook);
    snap.discrete_bin.active_id.push(LB_ID_OFFSET);
    snap.discrete_bin.bin_step.push(15);
    snap.discrete_bin.base_factor.push(5_000);
    snap.discrete_bin.var_fee_ctl.push(40_000);
    snap.discrete_bin.vol_accum.push(0);
    snap.discrete_bin.fee_a_in_ppm.push(0);
    snap.discrete_bin.fee_b_in_ppm.push(0);
    snap.discrete_bin
        .bin_page_range
        .push(RangeU32 { start: 0, len: 3 });
    snap.discrete_bin.bins.bin_id.extend_from_slice(&[
        LB_ID_OFFSET - 1,
        LB_ID_OFFSET,
        LB_ID_OFFSET + 1,
    ]);
    snap.discrete_bin.bins.reserve_x.extend_from_slice(&[
        0,
        50_000u128 * 1_000_000_000_000_000_000u128,
        100_000u128 * 1_000_000_000_000_000_000u128,
    ]);
    snap.discrete_bin.bins.reserve_y.extend_from_slice(&[
        100_000u128 * 1_000_000_000_000_000_000u128,
        50_000u128 * 1_000_000_000_000_000_000u128,
        0,
    ]);

    // 12: ProactivePmm (DODO)
    snap.proactive_pmm.pool_ids.push(PoolId(12));
    snap.proactive_pmm
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x3C)));
    snap.proactive_pmm.flavor.push(PmmFlavor::Dodo);
    snap.proactive_pmm.reserve0.push(U256Bytes::from(r_big_u));
    snap.proactive_pmm.reserve1.push(U256Bytes::from(r_big_u));
    snap.proactive_pmm
        .guide_price_e18
        .push(U256Bytes::from(WAD));
    snap.proactive_pmm
        .k_e18
        .push(U256Bytes::from(U256::from(500_000_000_000_000_000u64)));
    snap.proactive_pmm.b0.push(U256Bytes::from(r_big_u));
    snap.proactive_pmm.q0.push(U256Bytes::from(r_big_u));
    snap.proactive_pmm.r_state.push(DODO_R_ONE);
    snap.proactive_pmm.lp_fee_e18.push(1_000_000_000_000_000);
    snap.proactive_pmm.mt_fee_e18.push(0);
    snap.proactive_pmm.spread_e18.push(0);
    snap.proactive_pmm.coeff_e18.push(0);
    snap.proactive_pmm.max_gamma_e18.push(0);

    // 13: ShiftedCp (FluidDex)
    snap.shifted_cp.pool_ids.push(PoolId(13));
    snap.shifted_cp
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(0x3D)));
    snap.shifted_cp.flavor.push(ShiftedFlavor::FluidDex);
    snap.shifted_cp.real_r0.push(U256Bytes::from(r_big_u));
    snap.shifted_cp.real_r1.push(U256Bytes::from(r_big_u));
    snap.shifted_cp.virtual_r0.push(U256Bytes::from(r_big_u));
    snap.shifted_cp.virtual_r1.push(U256Bytes::from(r_big_u));
    snap.shifted_cp.fee_ppm_01.push(500);
    snap.shifted_cp.fee_ppm_10.push(500);
    snap.shifted_cp.fluid_curves.push(Some(fluid_curves(
        [1_000_000_000_000_000_000; 2],
        [0; 2],
        500_000_000_000_000_000,
        hpm_pool_state::FluidDualCurve::COLLATERAL_ENABLED,
    )));

    // Attach PoolVenueMeta derived from AMM_VENUES (with distinct gas overrides).
    let sample_venue = AMM_VENUES.first().unwrap();
    let mut custom_meta = sample_venue.to_pool_venue_meta();
    custom_meta.base_gas_units = 177_777;
    custom_meta.per_step_gas_units = 11_111;
    let metas = vec![custom_meta; all_kinds.len()];
    snap.set_venue_meta(metas)
        .expect("venue_meta length matches 14 pools");

    snap.validate_invariants()
        .expect("complete 14-family snapshot must validate");

    let archive = snap.to_rkyv_bytes().unwrap();
    let archived = PoolSnapshot::from_rkyv_bytes(&archive).unwrap();
    assert_eq!(
        archived.curve_crypto.future_a_gamma_time,
        snap.curve_crypto.future_a_gamma_time
    );
    assert_eq!(
        archived.shifted_cp.fluid_curves,
        snap.shifted_cp.fluid_curves
    );

    // Verify every single pool across all 14 partitions!
    let dx = U256::from(1_000u64) * WAD;
    let mut overlay = PoolOverlay::new(&snap);
    let mut snap_mut = snap.clone();

    for (idx, &kind) in all_kinds.iter().enumerate() {
        let pid = PoolId(u32::try_from(idx).unwrap());
        let spot = quote_pool_spot_rate_e18(&snap, pid, t0, t1, None).unwrap();
        assert!(spot > U256::ZERO, "spot rate must be > 0 for {kind:?}");

        let q_single = quote_pool_swap(&snap, pid, t0, t1, dx).unwrap();
        assert_eq!(q_single.pool_kind, kind);
        assert!(q_single.amount_out > U256::ZERO);
        assert_eq!(
            q_single.estimated_gas,
            estimate_pool_gas(&snap, pid, q_single.crossed_ticks, 999_999),
            "PoolVenueMeta gas override must take precedence for {kind:?}"
        );
        assert_eq!(estimate_pool_gas(&snap, pid, 2, 0), 177_777 + 2 * 11_111);

        // Two sequential hops via PoolOverlay MUST match apply_pool_swap in-place to 0 wei!
        let ov1 = overlay.apply_swap(pid, t0, t1, dx).unwrap();
        let ov2 = overlay.apply_swap(pid, t0, t1, dx).unwrap();
        let ap1 = apply_pool_swap(&mut snap_mut, pid, t0, t1, dx).unwrap();
        let ap2 = apply_pool_swap(&mut snap_mut, pid, t0, t1, dx).unwrap();
        assert_eq!(
            ov1.amount_out, q_single.amount_out,
            "leg1 overlay mismatch for {kind:?}"
        );
        assert_eq!(
            ap1.amount_out, q_single.amount_out,
            "leg1 apply mismatch for {kind:?}"
        );
        assert_eq!(
            ov2.amount_out, ap2.amount_out,
            "leg2 overlay vs apply_pool_swap mismatch for {kind:?}"
        );
    }
    snap_mut
        .validate_invariants()
        .expect("post-apply 14-family snapshot must stay valid");
}

// ================================================================================================
// 9. Proptest Suites (Monotonicity, Conservation & Strict Round-Trip Non-Profit)
// ================================================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn prop_curve_crypto_2coin_monotonic_d_preserving_and_no_arb(
        b0_units in 100_000u64..10_000_000u64,
        b1_units in 100_000u64..10_000_000u64,
        dx1_units in 100u64..10_000u64,
        dx_extra in 1u64..10_000u64,
    ) {
        let balances = [U256::from(b0_units) * WAD, U256::from(b1_units) * WAD];
        let ps = [WAD, WAD];
        let prec = [U256::from(1u64), U256::from(1u64)];
        let a_val = U256::from(400_000u64);
        let gamma = U256::from(145_000_000_000_000u64);
        let d_pre = newton_d(a_val, gamma, &balances).unwrap();
        let view = CurveCryptoPoolView {
            balances: &balances,
            price_scale: &ps,
            precisions: &prec,
            a: a_val,
            gamma,
            d: d_pre,
            mid_fee: 26_000_000,
            out_fee: 45_000_000,
            fee_gamma: U256::from(230_000_000_000_000u64),
            admin_fee: 5_000_000_000,
        };
        let dx1 = U256::from(dx1_units) * WAD;
        let dx2 = U256::from(dx1_units + dx_extra) * WAD;
        let q1 = quote_curve_crypto_exchange(&view, 0, 1, dx1).unwrap();
        let q2 = quote_curve_crypto_exchange(&view, 0, 1, dx2).unwrap();
        assert!(q2.amount_out >= q1.amount_out);
        let post_b = [q2.new_balance_in, q2.new_balance_out];
        let d_post = newton_d(view.a, view.gamma, &post_b).unwrap();
        assert!(d_post >= d_pre);
        if !q2.amount_out.is_zero() {
            let rev = quote_curve_crypto_exchange(
                &CurveCryptoPoolView { balances: &post_b, d: d_post, ..view },
                1,
                0,
                q2.amount_out,
            ).unwrap();
            assert!(rev.amount_out <= dx2);
        }
    }

    #[test]
    fn prop_gyro_2clp_and_eclp_monotonic_and_no_arb(
        b0_units in 200_000u64..5_000_000u64,
        b1_units in 200_000u64..5_000_000u64,
        dx1_units in 10u64..10_000u64,
        dx_extra in 1u64..10_000u64,
        fee_bps in 1u64..100u64,
    ) {
        let balances = [U256::from(b0_units) * WAD, U256::from(b1_units) * WAD];
        let scales = [WAD, WAD];
        let c45 = I256::try_from(707_106_781_186_547_524u128).unwrap();
        let eclp = derive_eclp_params(
            c45,
            c45,
            I256::try_from(980_000_000_000_000_000u128).unwrap(),
            I256::try_from(1_020_000_000_000_000_000u128).unwrap(),
            I256::try_from(2_000_000_000_000_000_000u128).unwrap(),
        ).unwrap();
        let dx1 = U256::from(dx1_units) * WAD;
        let dx2 = U256::from(dx1_units + dx_extra) * WAD;
        let fee_wad = fee_bps * 100_000_000_000_000;

        for flavor in [GyroFlavor::Gyro2, GyroFlavor::GyroE] {
            let view = GyroPoolView {
                flavor,
                balances: &balances,
                scaling_factors: &scales,
                swap_fee_wad: fee_wad,
                params: eclp,
            };
            let q1 = quote_gyro_exact_in(&view, 0, 1, dx1).unwrap();
            let q2 = quote_gyro_exact_in(&view, 0, 1, dx2).unwrap();
            assert!(q2.amount_out >= q1.amount_out);
            if !q2.amount_out.is_zero() {
                let post_b = [q2.new_balance_in, q2.new_balance_out];
                let rev = quote_gyro_exact_in(
                    &GyroPoolView { balances: &post_b, ..view },
                    1,
                    0,
                    q2.amount_out,
                ).unwrap();
                assert!(rev.amount_out <= dx2);
            }
        }
    }

    #[test]
    fn prop_discrete_bin_lb_monotonic_and_no_arb(
        r_active in 20_000u64..100_000u64,
        dx1_units in 10u64..15_000u64,
        dx_extra in 1u64..15_000u64,
        bin_step in 5u16..50u16,
    ) {
        let unit = 1_000_000_000_000_000_000u128;
        let bin_ids = [LB_ID_OFFSET - 1, LB_ID_OFFSET, LB_ID_OFFSET + 1];
        let res_x = [0u128, u128::from(r_active) * unit, 200_000u128 * unit];
        let res_y = [200_000u128 * unit, u128::from(r_active) * unit, 0];
        let view = DiscreteBinPoolView {
            flavor: BinFlavor::LiquidityBook,
            active_id: LB_ID_OFFSET,
            bin_step,
            base_factor: 5_000,
            var_fee_ctl: 20_000,
            vol_accum: 0,
            lb_volatility: None,
            fee_a_in_ppm: 0,
            fee_b_in_ppm: 0,
            bin_ids: &bin_ids,
            reserve_x: &res_x,
            reserve_y: &res_y,
        };
        let dx1 = U256::from(dx1_units) * WAD;
        let dx2 = U256::from(dx1_units + dx_extra) * WAD;
        let q1 = quote_discrete_bin_exact_in(&view, None, SwapDirection::ZeroForOne, dx1).unwrap();
        let q2 = quote_discrete_bin_exact_in(&view, None, SwapDirection::ZeroForOne, dx2).unwrap();
        assert!(q2.amount_out >= q1.amount_out);
        if !q2.amount_out.is_zero() {
            let rev = quote_discrete_bin_exact_in(
                &view,
                Some(&q2.post_state),
                SwapDirection::OneForZero,
                q2.amount_out,
            ).unwrap();
            assert!(rev.amount_out <= dx2);
        }
    }

    #[test]
    fn prop_pmm_dodo_and_woofi_monotonic_and_no_arb(
        price_u in 10u64..5_000u64,
        k_bps in 0u64..10_000u64,
        dx1_u in 1u64..50u64,
        dx_extra in 1u64..50u64,
    ) {
        let price = U256::from(price_u) * WAD;
        let b0 = U256::from(10_000u64) * WAD;
        let q0 = b0 * U256::from(price_u);
        let dx1 = U256::from(dx1_u) * WAD;
        let dx2 = U256::from(dx1_u + dx_extra) * WAD;

        let dodo = ProactivePmmView {
            flavor: PmmFlavor::Dodo,
            reserve0: b0,
            reserve1: q0,
            guide_price_e18: price,
            k_e18: U256::from(k_bps) * U256::from(100_000_000_000_000u64),
            b0,
            q0,
            r_state: DODO_R_ONE,
            lp_fee_e18: 1_000_000_000_000_000,
            mt_fee_e18: 0,
            spread_e18: 0,
            coeff_e18: 0,
            max_gamma_e18: 0,
            woofi: None,
        };
        let q1 = quote_pmm_exact_in(&dodo, SwapDirection::ZeroForOne, dx1).unwrap();
        let q2 = quote_pmm_exact_in(&dodo, SwapDirection::ZeroForOne, dx2).unwrap();
        assert!(q2.amount_out >= q1.amount_out);
        if !q2.amount_out.is_zero() {
            let rev = quote_pmm_exact_in(
                &ProactivePmmView {
                    reserve0: q2.new_reserve0,
                    reserve1: q2.new_reserve1,
                    r_state: q2.new_r_state,
                    ..dodo
                },
                SwapDirection::OneForZero,
                q2.amount_out,
            ).unwrap();
            assert!(rev.amount_out <= dx2);
        }

        let woofi = ProactivePmmView {
            flavor: PmmFlavor::WooFiSpmm,
            reserve0: b0,
            reserve1: q0,
            guide_price_e18: price,
            k_e18: U256::ZERO,
            b0: U256::ZERO,
            q0: U256::ZERO,
            r_state: 0,
            lp_fee_e18: 250_000_000_000_000,
            mt_fee_e18: 0,
            spread_e18: 1_000_000_000_000_000,
            coeff_e18: 100_000_000_000,
            max_gamma_e18: 500_000_000_000_000_000,
            woofi: None,
        };
        let w1 = quote_pmm_exact_in(&woofi, SwapDirection::ZeroForOne, dx1).unwrap();
        let w2 = quote_pmm_exact_in(&woofi, SwapDirection::ZeroForOne, dx2).unwrap();
        assert!(w2.amount_out >= w1.amount_out);
        if !w2.amount_out.is_zero() {
            let rev = quote_pmm_exact_in(
                &ProactivePmmView {
                    reserve0: w2.new_reserve0,
                    reserve1: w2.new_reserve1,
                    ..woofi
                },
                SwapDirection::OneForZero,
                w2.amount_out,
            ).unwrap();
            assert!(rev.amount_out <= dx2);
        }
    }

    #[test]
    fn prop_shifted_cp_monotonic_capped_and_no_arb(
        r0_u in 100_000u64..10_000_000u64,
        r1_u in 100_000u64..10_000_000u64,
        v0_u in 0u64..5_000_000u64,
        v1_u in 0u64..5_000_000u64,
        dx1_u in 1u64..10_000u64,
        dx_extra in 1u64..10_000u64,
        fee01 in 0u32..10_000u32,
        fee10 in 0u32..10_000u32,
    ) {
        let view = ShiftedCpPoolView {
            flavor: ShiftedFlavor::KyberDmm,
            real_r0: U256::from(r0_u) * WAD,
            real_r1: U256::from(r1_u) * WAD,
            virtual_r0: U256::from(v0_u) * WAD,
            virtual_r1: U256::from(v1_u) * WAD,
            fee_ppm_01: fee01,
            fee_ppm_10: fee10,
            strategy_id: U256::from(1),
            max_out_0: U256::ZERO,
            max_out_1: U256::ZERO,
        };
        let dx1 = U256::from(dx1_u) * WAD;
        let dx2 = U256::from(dx1_u + dx_extra) * WAD;
        let q1 = quote_shifted_cp_exact_in(&view, SwapDirection::ZeroForOne, dx1).unwrap();
        let q2 = quote_shifted_cp_exact_in(&view, SwapDirection::ZeroForOne, dx2).unwrap();
        assert!(q2.amount_out >= q1.amount_out);
        assert!(q2.amount_out < view.real_r1);
        if !q2.amount_out.is_zero() {
            let rev = quote_shifted_cp_exact_in(
                &ShiftedCpPoolView {
                    real_r0: q2.new_real_r0,
                    real_r1: q2.new_real_r1,
                    ..view
                },
                SwapDirection::OneForZero,
                q2.amount_out,
            ).unwrap();
            assert!(rev.amount_out <= dx2);
        }
    }

    #[test]
    fn prop_curve_crypto_3coin_and_gyro3_monotonic_and_no_arb(
        b0_u in 200_000u64..4_000_000u64,
        b1_u in 200_000u64..4_000_000u64,
        b2_u in 200_000u64..4_000_000u64,
        dx1_u in 100u64..10_000u64,
        dx_extra in 1u64..10_000u64,
    ) {
        let balances = [
            U256::from(b0_u) * WAD,
            U256::from(b1_u) * WAD,
            U256::from(b2_u) * WAD,
        ];
        let ps = [WAD, WAD, WAD];
        let prec = [U256::from(1u64), U256::from(1u64), U256::from(1u64)];
        let dx1 = U256::from(dx1_u) * WAD;
        let dx2 = U256::from(dx1_u + dx_extra) * WAD;

        // TriCrypto 3-coin
        let tri = CurveCryptoPoolView {
            balances: &balances,
            price_scale: &ps,
            precisions: &prec,
            a: U256::from(1_707_629u64),
            gamma: U256::from(11_809_167_828_997u64),
            d: U256::ZERO,
            mid_fee: 3_000_000,
            out_fee: 30_000_000,
            fee_gamma: U256::from(500_000_000_000_000u64),
            admin_fee: 5_000_000_000,
        };
        let t1 = quote_curve_crypto_exchange(&tri, 0, 2, dx1).unwrap();
        let t2 = quote_curve_crypto_exchange(&tri, 0, 2, dx2).unwrap();
        assert!(t2.amount_out >= t1.amount_out);
        if !t2.amount_out.is_zero() {
            let next_b = [t2.new_balance_in, balances[1], t2.new_balance_out];
            let rev = quote_curve_crypto_exchange(
                &CurveCryptoPoolView { balances: &next_b, ..tri },
                2,
                0,
                t2.amount_out,
            ).unwrap();
            assert!(rev.amount_out <= dx2);
        }

        // Gyro3 3-CLP
        let g3 = GyroPoolView {
            flavor: GyroFlavor::Gyro3,
            balances: &balances,
            scaling_factors: &ps,
            swap_fee_wad: 1_000_000_000_000_000,
            params: GyroEParams {
                c: I256::ZERO,
                s: I256::ZERO,
                alpha: I256::try_from(950_000_000_000_000_000u128).unwrap(),
                beta: I256::ZERO,
                lambda: I256::try_from(WAD).unwrap(),
                tau_alpha_x: I256::ZERO,
                tau_alpha_y: I256::ZERO,
                tau_beta_x: I256::ZERO,
                tau_beta_y: I256::ZERO,
                u: I256::ZERO,
                v: I256::ZERO,
                w: I256::ZERO,
                z: I256::ZERO,
                d_sq: I256::ZERO,
            },
        };
        let g1 = quote_gyro_exact_in(&g3, 0, 2, dx1).unwrap();
        let g2 = quote_gyro_exact_in(&g3, 0, 2, dx2).unwrap();
        assert!(g2.amount_out >= g1.amount_out);
        if !g2.amount_out.is_zero() {
            let next_b = [g2.new_balance_in, balances[1], g2.new_balance_out];
            let rev = quote_gyro_exact_in(
                &GyroPoolView { balances: &next_b, ..g3 },
                2,
                0,
                g2.amount_out,
            ).unwrap();
            assert!(rev.amount_out <= dx2);
        }
    }
}

#[test]
fn curve_crypto_matches_deployed_ann_and_keeps_admin_fee_in_reserve() {
    // Captured from CurveCryptoMathOptimized2.vy and CurveCryptoMathOptimized3.vy.
    // newton_D uses K0_prev=0. get_y uses the pinned D in the table, deliberately
    // offset from the fresh invariant, and post-input xp with 10,000 * WAD added.
    let cases = [
        (
            &[150_000u64, 90_000][..],
            400_000u64,
            145_000_000_000_000u64,
            232_713_917_931_974_351_363_585u128,
            232_714_917_931_974_351_363_585u128,
            84_333_457_950_674_490_212_208u128,
        ),
        (
            &[150_000u64, 100_000, 70_000][..],
            1_707_629,
            11_809_167_828_997,
            305_025_218_640_597_297_313_700,
            305_026_218_640_597_297_313_700,
            93_743_296_273_414_293_655_666,
        ),
    ];
    for (initial, ann, gamma, deployed_d, pinned_d, deployed_y) in cases {
        let balances: Vec<U256> = initial
            .iter()
            .map(|&value| U256::from(value) * WAD)
            .collect();
        let scales = vec![WAD; initial.len()];
        let precisions = vec![U256::from(1); initial.len()];
        let view = CurveCryptoPoolView {
            balances: &balances,
            price_scale: &scales,
            precisions: &precisions,
            a: U256::from(ann),
            gamma: U256::from(gamma),
            d: U256::from(pinned_d),
            mid_fee: 3_000_000,
            out_fee: 3_000_000,
            fee_gamma: WAD,
            admin_fee: 5_000_000_000,
        };
        let d = newton_d(view.a, view.gamma, &balances).unwrap();
        assert_eq!(d, U256::from(deployed_d));
        let input = U256::from(10_000) * WAD;
        let q = quote_curve_crypto_exchange(&view, 0, 1, input).unwrap();
        let out_balance = *balances.get(1).unwrap();
        let gross = out_balance - U256::from(deployed_y) - U256::from(1);
        let deployed_out = gross - gross * U256::from(view.mid_fee) / U256::from(10_000_000_000u64);
        assert_eq!(q.amount_out, deployed_out);
        assert_eq!(q.new_balance_in, balances.first().unwrap() + input);
        assert!(q.admin_fee_paid > U256::ZERO);
        assert_eq!(q.new_balance_out, out_balance - q.amount_out);
        let recalculated = quote_curve_crypto_exchange(
            &CurveCryptoPoolView {
                d: U256::ZERO,
                ..view
            },
            0,
            1,
            input,
        )
        .unwrap();
        assert!(recalculated.amount_out > q.amount_out);
        assert_eq!(
            quote_curve_crypto_exchange_at_time(&view, 0, 1, input, 99, 100).unwrap(),
            recalculated
        );
        assert_eq!(
            quote_curve_crypto_exchange_at_time(&view, 0, 1, input, 100, 100).unwrap(),
            q
        );
    }
}

#[test]
fn curve_registry_and_router_lookup_require_matching_wire_and_brand() {
    use alloy_primitives::keccak256;
    use hpm_protocols::router_for_venue_wire;

    let two_and_tri = AMM_VENUES.iter().filter(|venue| {
        venue.protocol_id == ProtocolId::CurveCryptoSwap
            && (venue.label.contains("TwoCrypto-NG") || venue.label.contains("TriCrypto-NG"))
    });
    assert_eq!(two_and_tri.count(), 8);
    for venue in AMM_VENUES
        .iter()
        .filter(|venue| venue.pool_kind == PoolKindTag::CurveCrypto)
    {
        assert!(matches!(
            venue.wire_abi,
            SwapWireAbi::CurveCryptoReceiver | SwapWireAbi::CurveV2Uint256
        ));
    }
    assert_eq!(
        keccak256("exchange(int128,int128,uint256,uint256,address)")
            .get(..4)
            .unwrap(),
        [0xdd, 0xc1, 0xf5, 0x9d],
    );
    assert_eq!(
        keccak256("exchange(uint256,uint256,uint256,uint256,address)")
            .get(..4)
            .unwrap(),
        [0xa6, 0x48, 0x33, 0xa0],
    );

    let chain = Chain::EthereumMainnet;
    let uniswap = venues_for_protocol_on_chain(ProtocolId::UniswapV2, chain)
        .next()
        .unwrap();
    assert!(uniswap.router.is_some());
    assert_eq!(
        router_for_venue(chain, ProtocolId::UniswapV2, uniswap.factory_or_vault),
        uniswap.router
    );
    assert_eq!(
        router_for_venue(chain, ProtocolId::SushiSwapV2, uniswap.factory_or_vault),
        None
    );
    assert_eq!(
        router_for_venue_wire(
            chain,
            ProtocolId::UniswapV2,
            uniswap.factory_or_vault,
            SwapWireAbi::UniV3Router02
        ),
        None
    );
    assert_eq!(
        router_for_venue_wire(
            chain,
            ProtocolId::UniswapV2,
            uniswap.factory_or_vault,
            SwapWireAbi::UniV2
        ),
        uniswap.router
    );
}

#[test]
fn liquidity_book_prices_sparse_funded_bin_at_absolute_reference_distance() {
    use hpm_protocols::math::discrete_bin::LiquidityBookVolatility;

    let funded = LB_ID_OFFSET + 5;
    let reference = LiquidityBookVolatility {
        id_reference: LB_ID_OFFSET,
        volatility_reference: 17_000,
        max_volatility_accumulator: 80_000,
    };
    let view = DiscreteBinPoolView {
        flavor: BinFlavor::LiquidityBook,
        active_id: LB_ID_OFFSET,
        bin_step: 20,
        base_factor: 5_000,
        var_fee_ctl: 40_000,
        vol_accum: 17_000,
        lb_volatility: Some(reference),
        fee_a_in_ppm: 0,
        fee_b_in_ppm: 0,
        bin_ids: &[funded],
        reserve_x: &[100 * 10u128.pow(18)],
        reserve_y: &[0],
    };
    let q = quote_discrete_bin_exact_in(&view, None, SwapDirection::OneForZero, WAD).unwrap();
    let fee = lb_total_fee_wad(view.base_factor, view.bin_step, view.var_fee_ctl, 67_000, 0);
    assert_eq!(q.post_state.vol_accum, 67_000);
    assert_eq!(q.fee_paid, fee);
    let capped = DiscreteBinPoolView {
        lb_volatility: Some(LiquidityBookVolatility {
            max_volatility_accumulator: 55_000,
            ..reference
        }),
        ..view
    };
    let q = quote_discrete_bin_exact_in(&capped, None, SwapDirection::OneForZero, WAD).unwrap();
    assert_eq!(q.post_state.vol_accum, 55_000);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers all WooPPV2 directions and replay state"
)]
fn woofi_mixed_decimals_fee_directions_and_gamma_are_replayed() {
    use hpm_pool_state::{ProactivePmmSoA, WooFiSecondBase};

    let chain = Chain::Base;
    let block = BlockRef {
        chain,
        number: 1,
        hash: B256::repeat_byte(1),
        parent_hash: B256::ZERO,
        state_root: B256::ZERO,
        timestamp: 1,
    };
    let tokens = [18, 6, 8]
        .into_iter()
        .enumerate()
        .map(|(i, decimals)| TokenMeta {
            address: AddressBytes::from(Address::repeat_byte(u8::try_from(i + 1).unwrap())),
            decimals,
            flags: TokenFlags::default(),
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 0,
        })
        .collect();
    let csr = PoolGraphCsr::build(
        3,
        &[&[TokenId(0), TokenId(1), TokenId(2)]],
        vec![PoolLocator {
            protocol_tag: PoolKindTag::ProactivePmm,
            flags: PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH),
            row_index: 0,
        }],
    )
    .unwrap();
    let bitmaps = PoolBitmaps::from_csr(&csr);
    let mut snapshot = PoolSnapshot::new(
        PoolSnapshotHeader::from_block_ref(block),
        tokens,
        csr,
        bitmaps,
    );
    let price = U256Bytes::from(U256::from(100_000_000));
    snapshot.proactive_pmm = ProactivePmmSoA {
        pool_ids: vec![PoolId(0)],
        addresses: vec![AddressBytes::from(Address::repeat_byte(4))],
        flavor: vec![PmmFlavor::WooFiSpmm],
        reserve0: vec![U256Bytes::from(U256::from(100) * WAD)],
        reserve1: vec![U256Bytes::from(U256::from(100_000_000))],
        guide_price_e18: vec![price],
        k_e18: vec![U256Bytes::default()],
        b0: vec![U256Bytes::default()],
        q0: vec![U256Bytes::default()],
        r_state: vec![0],
        lp_fee_e18: vec![0],
        mt_fee_e18: vec![0],
        spread_e18: vec![0],
        coeff_e18: vec![0],
        max_gamma_e18: vec![0],
        oracle_decimals: vec![8],
        fee_rate_e5: vec![0],
        max_notional_swap: vec![U256Bytes::from(U256::MAX)],
        woofi_second_base: vec![Some(WooFiSecondBase {
            reserve: U256Bytes::from(U256::from(10_000_000_000u64)),
            oracle_price: price,
            oracle_decimals: 8,
            fee_rate_e5: 100,
            max_gamma_e18: 10_000_000_000_000_000,
            coeff_e18: 10_000_000_000_000_000,
            max_notional_swap: U256Bytes::from(U256::MAX),
            ..WooFiSecondBase::default()
        })],
    };
    snapshot.validate_invariants().unwrap();
    let pool = PoolId(0);
    let (base, quote, second) = (TokenId(0), TokenId(1), TokenId(2));
    let exact = quote_pool_swap(&snapshot, pool, base, quote, WAD).unwrap();
    assert_eq!(exact.amount_out, U256::from(1_000_000));

    snapshot.proactive_pmm.coeff_e18.fill(5_000_000_000_000_000);
    assert!(matches!(
        quote_pool_swap(&snapshot, pool, base, quote, WAD),
        Err(ProtocolError::InsufficientLiquidity { .. })
    ));
    snapshot
        .proactive_pmm
        .max_gamma_e18
        .fill(5_000_000_000_000_000);
    snapshot.proactive_pmm.fee_rate_e5.fill(50);

    let mut overlay = PoolOverlay::new(&snapshot);
    let sold = overlay.apply_swap(pool, base, quote, WAD).unwrap();
    assert_eq!(sold.fee_paid, U256::from(497));
    assert_eq!(sold.amount_out, U256::from(994_503));
    let buy_from_pinned =
        quote_pool_swap(&snapshot, pool, quote, base, U256::from(1_000_000)).unwrap();
    let buy_from_post = overlay
        .quote_swap(pool, quote, base, U256::from(1_000_000))
        .unwrap();
    assert_eq!(buy_from_post.fee_paid, U256::from(500));
    assert!(buy_from_post.amount_out > buy_from_pinned.amount_out);

    let base_to_base = apply_pool_swap(&mut snapshot, pool, base, second, WAD).unwrap();
    assert_eq!(base_to_base.fee_paid, U256::from(995));
    assert_eq!(base_to_base.amount_out, U256::from(98_412_454));
    let table = &snapshot.proactive_pmm;
    assert_eq!(
        table.guide_price_e18.first().unwrap().to_u256(),
        U256::from(99_500_000)
    );
    assert_eq!(
        table.reserve1.first().unwrap().to_u256(),
        U256::from(99_999_005)
    );
    let other = table.woofi_second_base.first().unwrap().unwrap();
    assert!(other.oracle_price.to_u256() > price.to_u256());
    assert_eq!(
        other.reserve.to_u256(),
        U256::from(10_000_000_000u64) - base_to_base.amount_out
    );
}

fn fluid_curves(
    [col_r0, col_r1]: [u64; 2],
    [debt_r0, debt_r1]: [u64; 2],
    cap: u64,
    flags: u8,
) -> hpm_pool_state::FluidDualCurve {
    let word = |value| U256Bytes::from(U256::from(value));
    hpm_pool_state::FluidDualCurve {
        col_r0: word(col_r0),
        col_r1: word(col_r1),
        col_max_out_0: word(cap),
        col_max_out_1: word(cap),
        debt_r0: word(debt_r0),
        debt_r1: word(debt_r1),
        debt_max_out_0: word(cap),
        debt_max_out_1: word(cap),
        flags,
        revenue_cut_percent: 0,
    }
}

#[expect(clippy::unwrap_used, reason = "fixed two-token test graph is valid")]
fn two_token_snapshot(kind: PoolKindTag) -> PoolSnapshot {
    let tokens = Vec::from([1, 2].map(|byte| TokenMeta {
        address: Address::repeat_byte(byte).into(),
        decimals: 12,
        flags: TokenFlags::default(),
        custody_kind: CustodyKind::FungibleErc20,
        base_price_hint_e18: 0,
    }));
    let csr = PoolGraphCsr::build(
        2,
        &[&[TokenId(0), TokenId(1)]],
        vec![PoolLocator {
            protocol_tag: kind,
            flags: PoolFlags::default(),
            row_index: 0,
        }],
    )
    .unwrap();
    let bitmaps = PoolBitmaps::from_csr(&csr);
    PoolSnapshot::new(
        PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: 1,
            hash: B256::repeat_byte(1),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 100,
        }),
        tokens,
        csr,
        bitmaps,
    )
}

fn shifted_snapshot(flavor: ShiftedFlavor) -> PoolSnapshot {
    let mut snap = two_token_snapshot(PoolKindTag::ShiftedCp);
    snap.shifted_cp = hpm_pool_state::ShiftedCpSoA {
        pool_ids: vec![PoolId(0)],
        addresses: vec![Address::repeat_byte(3).into()],
        flavor: vec![flavor],
        real_r0: vec![U256::from(1000).into()],
        real_r1: vec![U256::from(1000).into()],
        virtual_r0: vec![U256Bytes::default()],
        virtual_r1: vec![U256Bytes::default()],
        fee_ppm_01: vec![0],
        fee_ppm_10: vec![0],
        ..hpm_pool_state::ShiftedCpSoA::default()
    };
    snap
}

#[test]
fn carbon_native_directional_orders_and_sequential_replay() {
    use hpm_pool_state::CarbonOrder;
    use hpm_protocols::math::shifted_cp::{
        carbon_trade_by_source_amount, decode_carbon_rate, quote_carbon_exact_in,
    };

    let rate = 1u128 << 46;
    assert_eq!(
        decode_carbon_rate((u64::from(48u8) << 48) + (1 << 47)).unwrap(),
        1u128 << 95
    );
    let order = CarbonOrder {
        y: 1_000,
        z: 1_000,
        a: rate,
        b: rate,
    };
    let fixed = CarbonOrder { a: 0, ..order };
    assert_eq!(carbon_trade_by_source_amount(order, 100).unwrap(), 24);
    assert_eq!(carbon_trade_by_source_amount(fixed, 100).unwrap(), 6);
    let id = (U256::from(7) << 128) | U256::from(22);
    let (fee_quote, [source, target]) = quote_carbon_exact_in(
        [order, fixed],
        id,
        10_000,
        SwapDirection::ZeroForOne,
        U256::from(100),
    )
    .unwrap();
    assert_eq!(
        (fee_quote.amount_out, fee_quote.fee_paid),
        (U256::from(5), U256::ONE)
    );
    assert_eq!((source.y, source.z, target.y), (1_100, 1_100, 994));
    assert_eq!(
        quote_carbon_exact_in(
            [order, fixed],
            id,
            0,
            SwapDirection::OneForZero,
            U256::from(100)
        )
        .unwrap()
        .0
        .amount_out,
        U256::from(24),
    );

    let mut snap = shifted_snapshot(ShiftedFlavor::CarbonAsym);
    let (pool, token0, token1, dx) = (PoolId(0), TokenId(0), TokenId(1), U256::from(100));
    snap.shifted_cp.carbon_strategy_id.push(id.into());
    assert!(quote_pool_swap(&snap, pool, token0, token1, dx).is_err());
    snap.shifted_cp.carbon_orders.push(Some([order, order]));
    *snap.shifted_cp.carbon_strategy_id.first_mut().unwrap() = U256Bytes::default();
    assert!(quote_pool_swap(&snap, pool, token0, token1, dx).is_err());
    *snap.shifted_cp.carbon_strategy_id.first_mut().unwrap() = id.into();

    let mut overlay = PoolOverlay::new(&snap);
    let first = overlay.apply_swap(pool, token0, token1, dx).unwrap();
    let next_input = U256::from(200);
    let second = overlay
        .apply_swap(pool, token0, token1, next_input)
        .unwrap();
    assert_eq!(first.amount_out, U256::from(24));
    assert_eq!(second.amount_out, U256::from(47));
    assert_eq!(
        apply_pool_swap(&mut snap, pool, token0, token1, dx).unwrap(),
        first
    );
    assert_eq!(
        apply_pool_swap(&mut snap, pool, token0, token1, next_input).unwrap(),
        second
    );
    let [source, target] = snap.shifted_cp.carbon_orders_at(0).unwrap();
    assert_eq!(
        (source.y, source.z, target.y, target.z),
        (1_300, 1_300, 929, 1_000)
    );
}

#[test]
fn carbon_parabolic_order_consumes_exact_capacity_before_target_fee() {
    use hpm_pool_state::CarbonOrder;
    use hpm_protocols::math::shifted_cp::{carbon_trade_by_source_amount, quote_carbon_exact_in};

    let order = CarbonOrder {
        y: 1000,
        z: 1000,
        a: 1 << 46,
        b: 1 << 46,
    };
    assert_eq!(carbon_trade_by_source_amount(order, 7999).unwrap(), 999);
    assert_eq!(carbon_trade_by_source_amount(order, 8000).unwrap(), 1000);
    assert!(matches!(
        carbon_trade_by_source_amount(order, 8017),
        Err(ProtocolError::InsufficientLiquidity { .. })
    ));
    let (quote, [source, target]) = quote_carbon_exact_in(
        [order; 2],
        U256::ONE,
        333,
        SwapDirection::ZeroForOne,
        U256::from(8000),
    )
    .unwrap();
    assert_eq!(quote.amount_out, U256::from(999));
    assert_eq!(quote.fee_paid, U256::ONE);
    assert_eq!(
        (source.y, source.z, target.y, target.z),
        (9000, 9000, 0, 1000)
    );
}

#[test]
fn fluid_collateral_only_rounds_fee_and_revenue_cut_independently() {
    use hpm_pool_state::FluidDualCurve;
    use hpm_protocols::math::shifted_cp::quote_fluid_t1_exact_in;

    let curves = FluidDualCurve {
        revenue_cut_percent: 37,
        ..fluid_curves(
            [1000, 1000],
            [0, 0],
            500,
            FluidDualCurve::COLLATERAL_ENABLED,
        )
    };
    let (quote, post) = quote_fluid_t1_exact_in(
        curves,
        [12; 2],
        3137,
        SwapDirection::ZeroForOne,
        U256::from(101),
    )
    .unwrap();
    assert_eq!(quote.amount_out, U256::from(90));
    assert_eq!(quote.fee_paid, U256::ONE);
    assert_eq!(post.col_r0, U256::from(1100).into());
    assert_eq!(post.col_r1, U256::from(910).into());
    assert_eq!(post.col_max_out_1, U256::from(410).into());
    assert_eq!(post.debt_r0, U256Bytes::default());
}

#[test]
fn fluid_native_dual_curve_split_caps_scaling_and_sequential_replay() {
    use hpm_pool_state::FluidDualCurve;
    use hpm_protocols::math::shifted_cp::{normalize_fluid_t1_reserve, quote_fluid_t1_exact_in};

    let adjusted = U256::from(1_000_000_000_000u64);
    assert_eq!(normalize_fluid_t1_reserve(adjusted, 18).unwrap(), WAD);
    assert_eq!(
        normalize_fluid_t1_reserve(adjusted, 6).unwrap(),
        U256::from(1_000_000)
    );
    let both = FluidDualCurve::COLLATERAL_ENABLED | FluidDualCurve::DEBT_ENABLED;
    let skewed = fluid_curves([1000, 1000], [1000, 100], 500, both);
    let balanced = fluid_curves([1000, 1000], [1000, 1000], 500, both);
    let dx = U256::from(100);
    let direction = SwapDirection::ZeroForOne;
    let quote = |curves| quote_fluid_t1_exact_in(curves, [12; 2], 0, direction, dx).unwrap();

    let (best, best_post) = quote(skewed);
    assert_eq!(best.amount_out, U256::from(90));
    assert_eq!(best_post.debt_r0, skewed.debt_r0);
    assert_eq!(best_post.debt_r1, skewed.debt_r1);
    let (split, split_post) = quote(balanced);
    assert_eq!(split.amount_out, U256::from(94));
    assert_eq!(split_post.col_r0, U256::from(1050).into());
    assert_eq!(split_post.debt_r0, U256::from(1050).into());
    let mut capped = balanced;
    capped.col_max_out_1 = U256::from(10).into();
    let (capped_quote, capped_post) = quote(capped);
    assert_eq!(capped_quote.amount_out, U256::from(91));
    assert_eq!(capped_post.col_max_out_1, U256Bytes::default());
    assert_eq!(capped_post.debt_max_out_1, U256::from(419).into());
    let disabled = FluidDualCurve {
        flags: FluidDualCurve::DEBT_ENABLED,
        ..balanced
    };
    let (debt_only, _) = quote(disabled);
    assert_eq!(debt_only.amount_out, U256::from(90));

    let mut snap = shifted_snapshot(ShiftedFlavor::FluidDex);
    let (pool, token0, token1) = (PoolId(0), TokenId(0), TokenId(1));
    assert!(quote_pool_swap(&snap, pool, token0, token1, dx).is_err());
    snap.shifted_cp.fluid_curves.push(Some(capped));
    assert_eq!(
        quote_pool_swap(&snap, pool, token0, token1, dx)
            .unwrap()
            .amount_out,
        capped_quote.amount_out
    );
    *snap.shifted_cp.fluid_curves.first_mut().unwrap() = Some(balanced);
    let mut overlay = PoolOverlay::new(&snap);
    let first = overlay.apply_swap(pool, token0, token1, dx).unwrap();
    let second = overlay.apply_swap(pool, token0, token1, dx).unwrap();
    assert_eq!(first.amount_out, U256::from(94));
    assert_eq!(second.amount_out, U256::from(86));
    assert_eq!(
        apply_pool_swap(&mut snap, pool, token0, token1, dx).unwrap(),
        first
    );
    assert_eq!(
        apply_pool_swap(&mut snap, pool, token0, token1, dx).unwrap(),
        second
    );
    let post = snap.shifted_cp.fluid_curves_at(0).unwrap();
    assert_eq!(post.debt_r0, U256::from(1100).into());
    assert_eq!(post.col_r1, U256::from(910).into());
    assert_eq!(post.debt_max_out_1, U256::from(410).into());
}

#[test]
fn fluid_execution_enforces_input_bounds_and_the_onchain_split_cap() {
    use hpm_pool_state::FluidDualCurve;
    use hpm_protocols::math::quote_pool_swap_for_execution;

    let mut snap = shifted_snapshot(ShiftedFlavor::FluidDex);
    let both = FluidDualCurve::COLLATERAL_ENABLED | FluidDualCurve::DEBT_ENABLED;
    let balanced = fluid_curves([10_000_000; 2], [10_000_000; 2], 8_000_000, both);
    let mut capped = balanced;
    capped.col_max_out_1 = U256::from(100_000).into();
    snap.shifted_cp.fluid_curves.push(Some(capped));
    let (pool, input, output) = (PoolId(0), TokenId(0), TokenId(1));
    let amount = U256::from(1_000_000);
    assert!(quote_pool_swap(&snap, pool, input, output, amount).is_ok());
    assert!(matches!(
        quote_pool_swap_for_execution(&snap, pool, input, output, amount),
        Err(ProtocolError::InsufficientLiquidity {
            detail: "Fluid's on-chain split exceeds a directional cap",
            ..
        })
    ));
    let mut overlay = PoolOverlay::for_execution(&snap);
    assert!(overlay.apply_swap(pool, input, output, amount).is_err());
    assert_eq!(overlay.touched_pool_count(), 0);

    *snap.shifted_cp.fluid_curves.first_mut().unwrap() = Some(balanced);
    assert!(matches!(
        quote_pool_swap_for_execution(&snap, pool, input, output, amount - U256::ONE),
        Err(ProtocolError::InvalidParameters(_))
    ));
    assert_eq!(
        quote_pool_swap_for_execution(&snap, pool, input, output, amount)
            .unwrap()
            .amount_out,
        U256::from(952_380),
    );
    assert!(
        quote_pool_swap_for_execution(&snap, pool, input, output, U256::from(10_000_000)).is_ok()
    );
    assert!(matches!(
        quote_pool_swap_for_execution(&snap, pool, input, output, U256::from(10_000_001)),
        Err(ProtocolError::InsufficientLiquidity {
            detail: "Fluid input exceeds half the enabled imaginary input reserves",
            ..
        })
    ));
}

#[test]
fn ekubo_v2_matches_compact_tick_and_swap_rounding() {
    // Exact values from Ekubo EVM v2.0.0 tickToSqrtRatio and swapResult.
    for (tick, price) in [
        (MIN_EKUBO_TICK, "18447191164202170524"),
        (-1, "340282196779882608775400081047712432128"),
        (1, "340282537062079388641046796912818126848"),
        (
            MAX_EKUBO_TICK,
            "6276949602062853172742588666607187473671941430179807625216",
        ),
    ] {
        let price = U256::from_str_radix(price, 10).unwrap();
        assert_eq!(get_ekubo_sqrt_ratio_at_tick(tick).unwrap(), price);
        assert_eq!(get_ekubo_tick_at_sqrt_ratio(price).unwrap(), tick);
    }
    assert!(get_ekubo_sqrt_ratio_at_tick(MIN_EKUBO_TICK - 1).is_err());
    assert!(get_ekubo_sqrt_ratio_at_tick(MAX_EKUBO_TICK + 1).is_err());

    let full_range = ClmmPoolView {
        sqrt_price_x96: Q128,
        tick: 0,
        liquidity: 10u128.pow(30),
        fee_ppm: 0,
        tick_spacing: 0,
        ticks: &[],
        liquidity_net: &[],
    };
    for direction in [SwapDirection::ZeroForOne, SwapDirection::OneForZero] {
        let dust = quote_ekubo_exact_in(&full_range, 0, direction, U256::ONE).unwrap();
        assert_eq!(dust.amount_out, U256::ZERO);
        assert_eq!(dust.fee_paid, U256::ONE);
        assert_eq!(dust.post_state.sqrt_price_x96, Q128);
    }
    let falling = quote_ekubo_exact_in(
        &ClmmPoolView {
            sqrt_price_x96: get_ekubo_sqrt_ratio_at_tick(-1000).unwrap(),
            tick: -1000,
            ..full_range
        },
        0,
        SwapDirection::ZeroForOne,
        U256::from(9_876_543_219u64),
    )
    .unwrap();
    assert_eq!(falling.amount_out, U256::from(9_866_671_587u64));
    assert_eq!(falling.fee_paid, U256::ZERO);
    assert_eq!(
        falling.post_state.sqrt_price_x96,
        U256::from(340_112_268_350_713_539_823_177_567_947_624_284_160u128)
    );
    let half_price = Q128 >> 1usize;
    let output_overflow = quote_ekubo_exact_in(
        &ClmmPoolView {
            sqrt_price_x96: half_price,
            tick: get_ekubo_tick_at_sqrt_ratio(half_price).unwrap(),
            liquidity: 1u128 << 127,
            ..full_range
        },
        0,
        SwapDirection::OneForZero,
        U256::ONE << 126,
    );
    assert!(matches!(
        output_overflow,
        Err(ProtocolError::Math(hpm_kernel::KernelMathError::Overflow))
    ));
    let boundary = ClmmPoolView {
        tick_spacing: 1,
        ticks: &[-1, 0, 1],
        liquidity_net: &[0, 5, 0],
        ..full_range
    };
    let at_tick = quote_ekubo_exact_in(&boundary, 1, SwapDirection::ZeroForOne, U256::ONE).unwrap();
    assert_eq!(at_tick.crossed_ticks, 1);
    assert_eq!(at_tick.post_state.liquidity, boundary.liquidity - 5);
    assert_eq!(at_tick.post_state.tick, -1);
    assert_eq!(at_tick.fee_paid, U256::ONE);
}

#[test]
fn ekubo_v2_rounds_each_sparse_bitmap_step_in_both_directions() {
    // With spacing 100 the first empty bitmap word ends at -12_700 / 12_800.
    let pool = ClmmPoolView {
        sqrt_price_x96: Q128,
        tick: 0,
        liquidity: 1_000_000,
        fee_ppm: 0,
        tick_spacing: 100,
        ticks: &[-20_000, 20_000],
        liquidity_net: &[1_000_000, -1_000_000],
    };
    for (direction, output, price) in [
        (
            SwapDirection::ZeroForOne,
            8_869,
            "337263855414974442205634181509664473088",
        ),
        (
            SwapDirection::OneForZero,
            8_870,
            "343328071235504219351385036269060882432",
        ),
    ] {
        let quote =
            quote_ekubo_exact_in(&pool, 98_765_432_100_000_000, direction, U256::from(9000))
                .unwrap();
        assert_eq!(quote.fee_paid, U256::from(49));
        assert_eq!(quote.amount_out, U256::from(output));
        assert_eq!(
            quote.post_state.sqrt_price_x96,
            U256::from_str_radix(price, 10).unwrap()
        );
        assert_eq!(quote.crossed_ticks, 0);
    }
}

#[test]
fn ekubo_snapshot_replay_uses_native_fee_and_requires_a_tick_window() {
    use hpm_pool_state::{ClmmSoA, TickWordCoverage};

    let mut snap = two_token_snapshot(PoolKindTag::UniV3);
    let native_fee = 27_670_116_110_564;
    let rounded_ppm_fee = 36_893_488_147_419;
    let q128 = U256::ONE << 128;
    let liquidity = 1_000_000_000_000_000_000u128;
    snap.uni_v3 = ClmmSoA {
        pool_ids: vec![PoolId(0)],
        addresses: vec![Address::repeat_byte(3).into()],
        sqrt_price_x96: vec![U256Bytes::from(q128)],
        tick: vec![0],
        liquidity: vec![liquidity],
        fee_ppm: vec![2],
        tick_spacing: vec![1000],
        tick_page_range: vec![RangeU32::default()],
        hydrated_word_bounds: vec![TickWordCoverage::None],
        flavor: vec![ClmmFlavor::EkuboQ128],
        ekubo_fee_q64: vec![Some(native_fee)],
        ..ClmmSoA::default()
    };
    let (pool, input, output, amount) = (
        PoolId(0),
        TokenId(1),
        TokenId(0),
        U256::from(1_000_000_000u64),
    );
    assert!(matches!(
        quote_pool_swap(&snap, pool, input, output, amount),
        Err(ProtocolError::TickWindowExhausted { .. })
    ));
    let signed = i128::try_from(liquidity).unwrap();
    *snap.uni_v3.tick_page_range.first_mut().unwrap() = snap
        .uni_v3
        .ticks
        .push_page(&[(-500_000, signed), (500_000, -signed)])
        .unwrap();
    let mut overlay = PoolOverlay::new(&snap);
    let quote = overlay.apply_swap(pool, input, output, amount).unwrap();
    assert_eq!(quote.fee_paid, U256::from(1_500));
    assert_eq!(quote.amount_out, U256::from(999_998_498));
    *snap.uni_v3.ekubo_fee_q64.first_mut().unwrap() = Some(rounded_ppm_fee);
    let rounded = quote_pool_swap(&snap, pool, input, output, amount).unwrap();
    assert_eq!(rounded.fee_paid, U256::from(2_000));
    assert_eq!(rounded.amount_out, U256::from(999_997_998));
    *snap.uni_v3.ekubo_fee_q64.first_mut().unwrap() = None;
    assert!(matches!(
        quote_pool_swap(&snap, pool, input, output, amount),
        Err(ProtocolError::InsufficientLiquidity { .. })
    ));
}

#[test]
fn liquidity_book_keeps_native_price_and_sub_ppm_fee_precision() {
    use hpm_protocols::math::discrete_bin::{
        LiquidityBookTiming, LiquidityBookVolatility, quote_discrete_bin_exact_in_at_time,
    };

    for (offset, price) in [
        (-5, "337741693623323203531822036264994997573"),
        (5, "342842152519247088068361045537940283404"),
    ] {
        assert_eq!(
            lb_price_from_id_x128(LB_ID_OFFSET + offset, 15).unwrap(),
            U256::from_str_radix(price, 10).unwrap()
        );
    }

    let view = DiscreteBinPoolView {
        flavor: BinFlavor::LiquidityBook,
        active_id: LB_ID_OFFSET,
        bin_step: 1,
        base_factor: 1,
        var_fee_ctl: 1,
        vol_accum: 500,
        lb_volatility: Some(LiquidityBookVolatility {
            id_reference: LB_ID_OFFSET - 1,
            volatility_reference: 100,
            max_volatility_accumulator: 20_000,
        }),
        fee_a_in_ppm: 1,
        fee_b_in_ppm: 1,
        bin_ids: &[LB_ID_OFFSET],
        reserve_x: &[10u128.pow(19)],
        reserve_y: &[10u128.pow(19)],
    };
    let q = quote_discrete_bin_exact_in_at_time(
        &view,
        None,
        SwapDirection::ZeroForOne,
        WAD,
        LiquidityBookTiming::default(),
        1,
    )
    .unwrap();
    assert_eq!(q.post_state.vol_accum, 0);
    assert_eq!(q.post_state.time_of_last_update, Some(1));
    assert_eq!(q.fee_paid, U256::from(10_000_000_000u64));
    assert_eq!(q.amount_out, WAD - q.fee_paid);
    assert!(matches!(
        quote_discrete_bin_exact_in(&view, None, SwapDirection::ZeroForOne, U256::ONE),
        Err(ProtocolError::InsufficientLiquidity { .. })
    ));
}

#[test]
fn liquidity_book_snapshot_updates_references_at_filter_and_decay_boundaries() {
    let funded = LB_ID_OFFSET + 5;
    let mut snap = two_token_snapshot(PoolKindTag::DiscreteBin);
    let page = snap
        .discrete_bin
        .bins
        .push_page(&[(funded, 100 * 10u128.pow(18), 0)])
        .unwrap();
    snap.discrete_bin.pool_ids.push(PoolId(0));
    snap.discrete_bin
        .addresses
        .push(Address::repeat_byte(3).into());
    snap.discrete_bin.pool_key_id.push(B256Bytes::default());
    snap.discrete_bin.flavor.push(BinFlavor::LiquidityBook);
    snap.discrete_bin.active_id.push(LB_ID_OFFSET);
    snap.discrete_bin.bin_step.push(20);
    snap.discrete_bin.base_factor.push(5_000);
    snap.discrete_bin.var_fee_ctl.push(40_000);
    snap.discrete_bin.vol_accum.push(80_000);
    snap.discrete_bin.id_reference.push(LB_ID_OFFSET - 2);
    snap.discrete_bin.volatility_reference.push(17_000);
    snap.discrete_bin.max_volatility_accumulator.push(120_000);
    snap.discrete_bin.fee_a_in_ppm.push(0);
    snap.discrete_bin.fee_b_in_ppm.push(0);
    snap.discrete_bin.bin_page_range.push(page);
    snap.discrete_bin.filter_period.push(10);
    snap.discrete_bin.decay_period.push(30);
    snap.discrete_bin.reduction_factor.push(5_000);
    snap.discrete_bin.time_of_last_update.push(100);
    let archive = snap.to_rkyv_bytes().unwrap();
    snap = PoolSnapshot::from_rkyv_bytes(&archive).unwrap();
    let (pool, input, output) = (PoolId(0), TokenId(1), TokenId(0));
    for (now, accumulator) in [(109, 87_000), (110, 90_000), (129, 90_000), (130, 50_000)] {
        snap.header.timestamp = now;
        let quote = quote_pool_swap(&snap, pool, input, output, WAD).unwrap();
        assert_eq!(
            quote.fee_paid,
            lb_total_fee_wad(5_000, 20, 40_000, accumulator, 0)
        );
    }
    snap.header.timestamp = 110;
    let mut overlay = PoolOverlay::new(&snap);
    let first = overlay.apply_swap(pool, input, output, WAD).unwrap();
    let second = overlay.apply_swap(pool, input, output, WAD).unwrap();
    assert_eq!(first.fee_paid, second.fee_paid);
    assert_eq!(
        apply_pool_swap(&mut snap, pool, input, output, WAD).unwrap(),
        first
    );
    assert_eq!(
        apply_pool_swap(&mut snap, pool, input, output, WAD).unwrap(),
        second
    );
    assert_eq!(snap.discrete_bin.id_reference, [LB_ID_OFFSET]);
    assert_eq!(snap.discrete_bin.volatility_reference, [40_000]);
    assert_eq!(snap.discrete_bin.time_of_last_update, [110]);
}
