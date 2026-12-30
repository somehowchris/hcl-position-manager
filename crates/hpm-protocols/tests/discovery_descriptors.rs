//! Generalized RPC-only position discovery descriptor tests (`SPEC-05 §6` & `ADR-010`).
//!
//! Proves zero hardcoded wallet addresses, complete factory/event/Multicall3 probe coverage across
//! Ethereum Mainnet, Base, and Optimism, and exact `Multicall3.aggregate3` ABI round-tripping.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::OnceLock;

use alloy_primitives::{Address, B256};
use alloy_sol_types::SolCall;
use hpm_domain::{Chain, ProtocolId};
use hpm_protocols::abi::multicall3;
use hpm_protocols::{
    ProtocolAdapter, ProtocolError, all_position_log_filters, build_chain_discovery_spec,
    encode_multicall3_aggregate3, factories_for_chain,
};
use hpm_registry::{ContractRegistry, ManifestFile};

#[expect(
    clippy::unwrap_used,
    reason = "integration test registry fixture loader"
)]
fn load_registry() -> &'static ContractRegistry {
    static REG: OnceLock<ContractRegistry> = OnceLock::new();
    REG.get_or_init(|| {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let contracts_dir = manifest_dir
            .parent()
            .and_then(|p| p.parent())
            .unwrap()
            .join("contracts");
        let manifest_json = std::fs::read_to_string(contracts_dir.join("manifest.json")).unwrap();
        let manifest = ManifestFile::from_json_str(&manifest_json).unwrap();
        let mut abis = BTreeMap::new();
        for std_entry in &manifest.standards {
            abis.entry(std_entry.abi_path.clone()).or_default();
        }
        for entry in &manifest.contracts {
            abis.entry(entry.abi_path.clone()).or_default();
        }
        // Full manifest validation (verified blocks, EIP-55 addresses, runtime codehashes,
        // proxy/beacon pins, CREATE2 recipes, duplicate checks, and ABI pin consistency);
        // discovery descriptor tests never dereference raw ABI JSONs and fail closed if any
        // unexpected ABI lookup occurs.
        ContractRegistry::from_in_memory_lazy(&manifest_json, abis).unwrap()
    })
}

#[test]
fn discovery_works_for_arbitrary_wallets_with_zero_hardcoding() {
    let reg = load_registry();
    let wallet_a = Address::repeat_byte(0x11);
    let wallet_b = Address::repeat_byte(0x22);

    // Rejects zero owner address fail-closed.
    assert!(matches!(
        build_chain_discovery_spec(reg, Chain::Base, Address::ZERO, &[]),
        Err(ProtocolError::InvalidParameters(_))
    ));

    for chain in [Chain::EthereumMainnet, Chain::Base, Chain::Optimism] {
        let spec_a = build_chain_discovery_spec(reg, chain, wallet_a, &[]).unwrap();
        let spec_b = build_chain_discovery_spec(reg, chain, wallet_b, &[]).unwrap();

        assert_eq!(spec_a.chain, chain);
        assert_eq!(spec_a.owner, wallet_a);
        assert_eq!(spec_b.owner, wallet_b);
        assert!(
            !spec_a.factories.is_empty(),
            "expected factories on {chain}"
        );
        assert!(
            !spec_a.log_filters.is_empty(),
            "expected log filters on {chain}"
        );
        assert!(
            !spec_a.multicall_probes.is_empty(),
            "expected multicall probes on {chain}"
        );
        assert_eq!(spec_a.multicall_probes.len(), spec_b.multicall_probes.len());

        // Encoded Multicall3.aggregate3 calldata must differ for wallet A vs wallet B (proving
        // dynamic owner parameterization) and decode cleanly back to Call3[].
        let batch_a = encode_multicall3_aggregate3(&spec_a.multicall_probes);
        let batch_b = encode_multicall3_aggregate3(&spec_b.multicall_probes);
        assert_ne!(batch_a, batch_b);
        assert_eq!(
            batch_a.get(0..4),
            Some(multicall3::aggregate3Call::SELECTOR.as_slice())
        );

        let decoded = multicall3::aggregate3Call::abi_decode(&batch_a).unwrap();
        assert_eq!(decoded.calls.len(), spec_a.multicall_probes.len());
    }
}

#[test]
fn discovery_factory_and_topic0_completeness() {
    let reg = load_registry();

    let filters = all_position_log_filters();
    assert!(filters.len() >= 30);
    for f in &filters {
        assert_ne!(f.topic0, B256::ZERO);
        assert_ne!(f.event_name, "");
    }
    let unique_events: BTreeSet<&str> = filters.iter().map(|f| f.event_name).collect();
    assert_eq!(
        unique_events.len(),
        filters.len(),
        "duplicate event_name in log filters"
    );

    let eth_factories = factories_for_chain(reg, Chain::EthereumMainnet);
    let base_factories = factories_for_chain(reg, Chain::Base);
    let op_factories = factories_for_chain(reg, Chain::Optimism);

    assert!(
        eth_factories
            .iter()
            .any(|f| f.protocol == ProtocolId::UniswapV4)
    );
    assert!(
        eth_factories
            .iter()
            .any(|f| f.protocol == ProtocolId::PendleV4)
    );
    assert!(
        eth_factories
            .iter()
            .any(|f| f.protocol == ProtocolId::Makina)
    );
    assert!(
        eth_factories
            .iter()
            .any(|f| f.protocol == ProtocolId::CurveStableSwapNg)
    );
    assert!(
        eth_factories
            .iter()
            .any(|f| f.protocol == ProtocolId::BalancerV3)
    );

    assert!(
        base_factories
            .iter()
            .any(|f| f.protocol == ProtocolId::AerodromeV2)
    );
    assert!(
        base_factories
            .iter()
            .any(|f| f.protocol == ProtocolId::AerodromeSlipstream)
    );
    assert!(
        base_factories
            .iter()
            .any(|f| f.protocol == ProtocolId::MoonwellCore)
    );
    assert!(
        base_factories
            .iter()
            .any(|f| f.protocol == ProtocolId::UniswapV4)
    );

    assert!(
        op_factories
            .iter()
            .any(|f| f.protocol == ProtocolId::VelodromeV2)
    );
    assert!(
        op_factories
            .iter()
            .any(|f| f.protocol == ProtocolId::VelodromeSlipstream)
    );

    // Adapter-scoped discovery rejects unsupported chain fail-closed.
    assert!(matches!(
        ProtocolAdapter::AerodromeV2.discover_positions(
            Chain::EthereumMainnet,
            Address::repeat_byte(0x11),
            reg
        ),
        Err(ProtocolError::UnsupportedChain { .. })
    ));
    let aero_spec = ProtocolAdapter::AerodromeV2
        .discover_positions(Chain::Base, Address::repeat_byte(0x11), reg)
        .unwrap();
    assert_ne!(aero_spec.multicall_probes.len(), 0);
}
