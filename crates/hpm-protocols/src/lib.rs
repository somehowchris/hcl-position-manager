#![doc = include_str!("../README.md")]

//! Declarative `.hcl` protocol module registry, exact `U256` swap/lending/vault/yield math,
//! closed-enum Top-50 `DeFi` metadata catalog, clean-room `alloy-sol-types` ABI bindings, and
//! generalized RPC-only position discovery descriptors (`SPEC-05`).
//!
//! Per-protocol action templates, contract bindings, and composition graphs live declaratively in
//! Terraform-style `.hcl` modules under `protocols/` and are compiled by dogfooding our pure typed
//! `hpm-hcl` compiler via [`ProtocolModuleRegistry`] (ZERO `rhai`, ZERO hardcoded per-protocol
//! Rust action builders). Rust is reserved strictly for exact `U256` math kernels, lending health,
//! Makina MSB/Merkle helpers, ABI descriptors, and generalized RPC-only discovery.
//!
//! Strictly obeys the Rust Engineering Constitution:
//! - ZERO `dyn` trait objects, ZERO `Box` in hot paths, ZERO `unsafe`, ZERO `f32`/`f64`
//! - ZERO non-test `unwrap`/`expect`/`panic!`/`as`-casts/unchecked indexing
//! - ZERO network/RPC dependencies (`hpm-protocols -> {hpm-hcl, hpm-registry, hpm-pool-state, hpm-kernel, hpm-domain}`)
//! - ZERO hardcoded wallet addresses (`ADR-010`) and ZERO vendored BUSL-1.1 code (`ADR-017`).

pub mod abi;
pub mod actions;
pub mod amm_registry;
pub mod catalog;
pub mod discovery;
pub mod error;
pub mod hcl_modules;
pub mod lending;
pub mod makina;
pub mod math;
pub mod vaults;
pub mod yield_tokens;

pub use actions::{
    DecomposedYieldSlice, GaugeStakingStatus, PositionDecomposition, RawPositionState,
};
pub use amm_registry::{
    AMM_VENUES, AmmVenueDescriptor, DiscoveryAdapterKind, SINGLETON_GROUP_AMBIENT,
    SINGLETON_GROUP_BALANCER_V2, SINGLETON_GROUP_BALANCER_V3, SINGLETON_GROUP_EKUBO,
    SINGLETON_GROUP_NONE, SINGLETON_GROUP_PANCAKE_INFINITY, SINGLETON_GROUP_UNIV4, VenueGasProfile,
    distinct_protocol_count, distinct_protocol_family_count, factory_registry_for_protocol_wire,
    factory_registry_for_protocol_wire_indexed, gas_profile_for_wire_abi, is_executable_descriptor,
    router_for_protocol_wire, router_for_protocol_wire_indexed, router_for_venue,
    router_for_venue_indexed, router_for_venue_wire, router_for_venue_wire_indexed,
    singleton_group_for_anchor, singleton_group_for_anchor_indexed, swap_calldata_bytes,
    venue_by_factory, venue_by_factory_indexed, venues_by_factory, venues_by_factory_indexed,
    venues_for_chain, venues_for_pool_kind, venues_for_protocol, venues_for_protocol_on_chain,
};
pub use catalog::{
    ALL_PROTOCOLS, ChainMask, CustodyProfile, ExitLiquidityKind, ProtocolAdapter,
    ProtocolDescriptor, ProtocolTier, ProtocolVerb, ProtocolVerbMask, SyComposability,
    YieldMetadata, describe_protocol, protocol_from_manifest_fields, resolve_manifest_contracts,
    validate_position_composition,
};
pub use discovery::{
    DiscoveryProbeSpec, FactoryDescriptor, LogTopicFilterSpec, MulticallProbeCall, OwnerTopicSlot,
    ProbeKind, all_position_log_filters, build_chain_discovery_spec, encode_multicall3_aggregate3,
    factories_for_chain, probe_aave_account_data, probe_aave_v4_spoke_account, probe_clmm_position,
    probe_erc20_balance, probe_erc721_balance, probe_gauge_earned,
    probe_moonwell_account_liquidity, probe_morpho_position, probe_univ4_pool_state,
};
pub use error::ProtocolError;
pub use hcl_modules::{
    CompiledDiscoveryBinding, PROTOCOLS_MANIFEST_SCHEMA_VERSION, ProtocolModuleEntry,
    ProtocolModuleKind, ProtocolModuleRegistry, ProtocolModuleVerificationSummary,
    derive_discovery_factories_from_compiled,
};
pub use hpm_domain::{ProtocolArchetype, ProtocolId, ReceiptStandard};
pub use lending::{
    AaveV4SpokeContext, MorphoMarketState, aave_atoken_balance, aave_variable_debt_balance,
    check_compound_error_code, ensure_min_health_bps, lt_adjusted_health,
    max_additional_borrow_base, moonwell_mtokens_to_underlying, moonwell_underlying_to_mtokens,
    validate_moonwell_liquidity,
};
pub use makina::{
    MAKINA_MAX_STATE_SLOTS, MakinaDialectMetadata, MakinaMachineState, MakinaSecurityModuleState,
    makina_dialect_metadata, makina_msb_bitmap_bit,
};
pub use math::{
    PoolOverlay, PreparedPoolQuote, SwapQuote, apply_pool_swap, estimate_pool_gas,
    quote_pool_spot_rate_e18, quote_pool_swap,
};
pub use vaults::{
    BeefyClmVaultState, BeefyClmWithdrawAmounts, BeefyV7Valuation, CooldownStatus,
    evaluate_beefy_v7_shares, lst_shares_to_underlying, lst_valuation_outcome,
    underlying_to_lst_shares, validate_beefy_clm_to_pendle_sy, validate_weth_deposit_gas_reserve,
    weth_manifest_id,
};
pub use yield_tokens::{
    MaturityPhase, SpectraPrincipalState, compute_pendle_approx_params, maturity_phase,
    pendle_py_minted_from_sy, pendle_sy_redeemed_from_py, spectra_ibt_to_principal,
    spectra_post_maturity_redeem_for_ibt, spectra_yt_accrued_yield_ibt,
};

/// Canonical schema version for protocol adapter metadata.
pub const PROTOCOLS_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;
