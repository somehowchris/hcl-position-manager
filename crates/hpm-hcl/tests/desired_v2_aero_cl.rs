//! PR-38.4 desired-state compilation & regression tests for `aero.cl_position`,
//! `uniswap_v3.swap_router02`, and `weth.wrap` (design §9.3, §9.5, §9.7; tasks 38.1–38.4).

#![expect(
    clippy::expect_used,
    clippy::too_many_lines,
    reason = "integration test assertions and fixture setup"
)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use alloy_primitives::{Address, U256, address, keccak256};
use hpm_domain::{AssetId, Chain, DiagCode, FileId, ResourceAddress, SourceFile};
use hpm_execution_ir::model::{
    AttrName, AttrValue, Discovery, FundingMode, IdentityKind, InitialPolicy, PoolKindSlug,
    TransitionKey, VenueKind,
};
use hpm_hcl::{
    CompileMode, CompileOptions, CompiledFile, CompiledStrategy, ModuleResolutionPolicy,
    compile_any,
};
use hpm_registry::ContractRegistry;

const WETH_BASE: Address = address!("0x4200000000000000000000000000000000000006");
const USDC_BASE: Address = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn registry() -> &'static ContractRegistry {
    static REG: OnceLock<ContractRegistry> = OnceLock::new();
    REG.get_or_init(|| {
        ContractRegistry::load_from_dir(&repo_root().join("contracts"))
            .expect("canonical contracts registry")
    })
}

fn collect_hcl_modules(dir: &Path, root: &Path, out: &mut BTreeMap<String, String>) {
    for entry in std::fs::read_dir(dir).expect("read_dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_hcl_modules(&path, root, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("hcl") {
            let rel = path
                .strip_prefix(root)
                .expect("relative path")
                .to_string_lossy()
                .replace('\\', "/");
            let text = std::fs::read_to_string(&path).expect("read hcl module");
            out.insert(rel, text);
        }
    }
}

fn repo_modules() -> &'static BTreeMap<String, String> {
    static MODS: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    MODS.get_or_init(|| {
        let root = repo_root();
        let mut out = BTreeMap::new();
        collect_hcl_modules(&root.join("protocols"), &root, &mut out);
        out
    })
}

fn selector_of(sig: &str) -> [u8; 4] {
    let h = keccak256(sig.as_bytes());
    let mut sel = [0_u8; 4];
    sel.copy_from_slice(h.as_slice().get(..4).expect("4-byte selector"));
    sel
}

fn compile_fixture_text(text: &str) -> (Option<CompiledFile>, Vec<DiagCode>) {
    let file = SourceFile::new(FileId(0), "aero-cl.hcl", text).expect("source");
    let opts = CompileOptions {
        mode: CompileMode::Check,
        module_resolution: ModuleResolutionPolicy::RegistryOnly,
        contracts_dir: Some(repo_root().join("contracts")),
        modules: repo_modules().clone(),
        ..CompileOptions::default()
    };
    let outcome = compile_any(&file, Some(registry()), &opts);
    let codes = outcome
        .diagnostics
        .diagnostics
        .iter()
        .map(|d| d.code)
        .collect();
    (outcome.file, codes)
}

fn compile_aero_cl_fixture() -> CompiledStrategy {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v2/aero-cl.hcl");
    let text = std::fs::read_to_string(&path).expect("read aero-cl.hcl fixture");
    let (file, codes) = compile_fixture_text(&text);
    assert!(
        codes.is_empty(),
        "aero-cl.hcl fixture failed with diagnostics: {codes:?}"
    );
    match file {
        Some(CompiledFile::V2(strategy)) => Some(*strategy),
        _ => None,
    }
    .expect("expected CompiledFile::V2")
}

#[test]
fn aero_cl_fixture_compiles_with_cl_attrs_and_three_venues() {
    let strategy = compile_aero_cl_fixture();

    let addr = ResourceAddress::new("weth_usdc_cl", None).expect("resource address");
    let desired_res = strategy
        .desired
        .resources
        .get(&addr)
        .expect("position.weth_usdc_cl in desired state");
    assert_eq!(desired_res.chain, Chain::Base);
    assert_eq!(
        desired_res.type_ref.module_source,
        "protocols/aero/provider.hcl"
    );
    assert_eq!(desired_res.type_ref.resource, "cl_position");

    let usdc_id = AssetId::erc20(Chain::Base, USDC_BASE);
    assert_eq!(
        desired_res
            .attrs
            .get(&AttrName::new("pool").expect("pool attr")),
        Some(&AttrValue::PoolKey {
            token0: WETH_BASE,
            token1: USDC_BASE,
            tick_spacing: 100,
        })
    );
    assert_eq!(
        desired_res
            .attrs
            .get(&AttrName::new("range").expect("range attr")),
        Some(&AttrValue::TickRange {
            lower: -200_000,
            upper: -190_000,
        })
    );
    assert_eq!(
        desired_res
            .attrs
            .get(&AttrName::new("staked").expect("staked attr")),
        Some(&AttrValue::Flag(true))
    );
    let initial = desired_res.initial.as_ref().expect("initial funding");
    assert_eq!(initial.asset, usdc_id);
    assert_eq!(initial.amount, U256::from(1_000_000_000_u64));

    // Provider resource metadata.
    let res = strategy
        .providers
        .resource(&desired_res.type_ref)
        .expect("aero.cl_position compiled resource");
    let spec = res.spec();
    assert_eq!(spec.identity, IdentityKind::Bound);
    assert_eq!(spec.funding, FundingMode::ClmmPair);
    assert_eq!(spec.discovery, Discovery::Declared);
    assert_eq!(spec.initial, InitialPolicy::Accepted);
    assert!(spec.transitions.contains(&TransitionKey::Create));
    assert!(spec.transitions.contains(&TransitionKey::Update(
        AttrName::new("staked").expect("staked")
    )));
    assert!(spec.transitions.contains(&TransitionKey::Increase));
    assert!(spec.transitions.contains(&TransitionKey::Decrease));
    assert!(spec.transitions.contains(&TransitionKey::Harvest));
    assert!(spec.transitions.contains(&TransitionKey::Destroy));

    // All three venues loaded on Base with exact slugs, commands, and proven selectors.
    let venues: Vec<_> = strategy.providers.venues(Chain::Base).collect();
    assert_eq!(venues.len(), 3, "expected metarouter, swap_router02, wrap");

    let metarouter = venues
        .iter()
        .find(|v| v.name == "metarouter")
        .expect("metarouter venue");
    assert_eq!(
        metarouter.pool_kinds,
        vec![
            PoolKindSlug::new("aero_cl").expect("aero_cl"),
            PoolKindSlug::new("aero_v2").expect("aero_v2"),
        ]
    );
    let fee_cap = metarouter.fee_cap.as_ref().expect("metarouter fee_cap");
    assert_eq!(fee_cap.selector, selector_of("dynamicFeeConfig(address)"));
    assert!(metarouter.twap.is_some());
    assert!(metarouter.eligibility.is_some());
    let batch = match &metarouter.kind {
        VenueKind::CommandBatch(b) => Some(b),
        VenueKind::PerLeg(_) => None,
    }
    .expect("metarouter must be CommandBatch");
    assert_eq!(batch.forbidden_flags, 128);
    assert_eq!(batch.exact_in.len(), 2);
    assert_eq!(
        batch
            .exact_in
            .get(&PoolKindSlug::new("aero_cl").expect("aero_cl"))
            .expect("cl cmd")
            .id,
        0
    );
    assert_eq!(
        batch
            .exact_in
            .get(&PoolKindSlug::new("aero_v2").expect("aero_v2"))
            .expect("v2 cmd")
            .id,
        8
    );
    assert_eq!(batch.balance_check.id, 14);

    let uni = venues
        .iter()
        .find(|v| v.name == "swap_router02")
        .expect("swap_router02 venue");
    assert_eq!(
        uni.pool_kinds,
        vec![PoolKindSlug::new("uni_v3").expect("uni_v3")]
    );
    assert_eq!(
        uni.fee_cap.as_ref().expect("uni fee_cap").selector,
        selector_of("fee()")
    );
    assert!(matches!(
        &uni.kind,
        VenueKind::PerLeg(per_leg) if per_leg.deadline_wrapper.is_some()
    ));

    let wrap = venues
        .iter()
        .find(|v| v.name == "wrap")
        .expect("wrap venue");
    assert_eq!(wrap.pool_kinds, Vec::<PoolKindSlug>::new());
    assert!(matches!(
        &wrap.kind,
        VenueKind::PerLeg(per_leg)
            if per_leg.selector == selector_of("deposit()") && per_leg.deadline_wrapper.is_none()
    ));
}

#[test]
fn aero_cl_rejects_invalid_pool_key_and_tick_range_with_e3107() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v2/aero-cl.hcl");
    let base = std::fs::read_to_string(&path).expect("read aero-cl.hcl");

    // Non-canonical token ordering (USDC > WETH).
    let reversed = base.replacen(
        "token0 = asset.weth, token1 = asset.usdc",
        "token0 = asset.usdc, token1 = asset.weth",
        1,
    );
    let (_, codes) = compile_fixture_text(&reversed);
    assert!(
        codes.contains(&DiagCode::E3107),
        "non-canonical pool_key must emit E3107, got {codes:?}"
    );

    // Non-positive tick_spacing.
    let zero_spacing = base.replacen("tick_spacing = 100", "tick_spacing = 0", 1);
    let (_, codes) = compile_fixture_text(&zero_spacing);
    assert!(
        codes.contains(&DiagCode::E3107),
        "zero tick_spacing must emit E3107, got {codes:?}"
    );

    // Inverted tick range (lower >= upper).
    let inverted_range = base.replacen(
        "lower = -200000, upper = -190000",
        "lower = -190000, upper = -190000",
        1,
    );
    let (_, codes) = compile_fixture_text(&inverted_range);
    assert!(
        codes.contains(&DiagCode::E3107),
        "lower >= upper tick_range must emit E3107, got {codes:?}"
    );
}

#[test]
fn v1_examples_02_and_03_compile_unchanged() {
    let expected = [
        (
            "examples/02-aerodrome-cl-autocompound.hcl",
            "0x1a1d3d54ef599155c9bd8393a23ef06a11f7e0e8307f33915154dac2fa39ee73",
        ),
        (
            "examples/03-base-stablecoin-portfolio.hcl",
            "0x783d0f7ad5eff2b0debb314ffa7d30f770536ed9dcee7829a413d4fab18034f3",
        ),
    ];
    for (rel, expected_id) in expected {
        let full = repo_root().join(rel);
        let text = std::fs::read_to_string(&full).expect("read v1 example");
        let file = SourceFile::new(FileId(0), rel, text).expect("source");
        let opts = CompileOptions {
            mode: CompileMode::Check,
            module_resolution: ModuleResolutionPolicy::RegistryOnly,
            contracts_dir: Some(repo_root().join("contracts")),
            modules: repo_modules().clone(),
            ..CompileOptions::default()
        };
        let outcome = compile_any(&file, Some(registry()), &opts);
        assert!(
            !outcome.diagnostics.has_errors(),
            "v1 example `{rel}` regressed: {:?}",
            outcome.diagnostics.diagnostics
        );
        let program = match outcome.file {
            Some(CompiledFile::V1(program)) => Some(program),
            _ => None,
        }
        .expect("v1 example must still compile as V1");
        assert_eq!(
            format!("{:#x}", program.program_id.0),
            expected_id,
            "v1 example `{rel}` program_id changed"
        );
    }
}
