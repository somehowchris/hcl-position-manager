//! Sans-IO swap-group binding tests for `CallBinder` (design §5.1 "Binding", PR-37.4).

#![expect(
    clippy::expect_used,
    clippy::too_many_lines,
    reason = "integration test fixtures and assertions"
)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::OnceLock;

use alloy_dyn_abi::{DynSolType, DynSolValue};
use alloy_primitives::{Address, B256, Bytes, U256, address, keccak256};
use hpm_domain::{
    AccountCode, AssetId, BlockRef, Chain, ContractId, DiagCode, EarmarkKey, FileId, SourceFile,
};
use hpm_execution_ir::model::{
    AccountObservation, ApprovalSpec, BalanceCheckSpec, BoundKind, BoundSource, BucketId,
    BucketInput, ChainObservation, ChainRulesProbe, CodeIdentity, Intent, IntentIndex, IntentKind,
    IntentSet, IntentStatus, LegKind, ObservedState, PoolKindSlug, ReadKind, ReadOutcome,
    ReadResult, RoundPlan, SwapGroup, SwapIntent, SwapLegSpec, TokenStandard, VenueKind,
    YieldClass,
};
use hpm_hcl::bind::{BindError, BoundLegCoverage, BoundUnit, CallBinder};
use hpm_hcl::provider::{ProviderLibrary, compile_provider};
use hpm_hcl::{CompileMode, CompileOptions, CompiledFile, CompiledStrategy, compile_any};
use hpm_registry::{ContractRegistry, ManifestFile};

const HOLDER: Address = address!("0x1111111111111111111111111111111111111111");
const WETH_BASE: Address = address!("0x4200000000000000000000000000000000000006");
const USDC_BASE: Address = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
const AERO_BASE: Address = address!("0x940181a94A35A4569E4529A3CDfB74e38FD98631");
const POOL_CL: Address = address!("0x2222222222222222222222222222222222222222");
const POOL_UNI: Address = address!("0x3333333333333333333333333333333333333333");
const POOL_UNI_HOP2: Address = address!("0x4444444444444444444444444444444444444444");

#[expect(
    clippy::expect_used,
    reason = "tests load the canonical repository contract registry"
)]
fn registry() -> &'static ContractRegistry {
    static REGISTRY: OnceLock<ContractRegistry> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        const USED_IDS: &[&str] = &[
            "aero_metarouter_base",
            "aero_cl_factory_base",
            "aero_cl_pool_impl_base",
            "uniswap_v3_swap_router02_base",
            "uniswap_v3_swap_router02_eth",
            "uniswap_v3_factory_base",
            "uniswap_v3_factory_eth",
            "weth_base",
            // Registers `abis/uniswap/UniswapV3Pool.json` for `interface "uni_pool"`.
            "uniswap_v3_pool_sample_eth",
        ];
        let contracts = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        let raw = std::fs::read_to_string(contracts.join("manifest.toml"))
            .expect("read contracts/manifest.toml");
        let mut manifest = ManifestFile::from_toml_str(&raw).expect("parse manifest.toml");
        manifest
            .contracts
            .retain(|c| USED_IDS.contains(&c.id.as_str()));
        ContractRegistry::from_manifest(&contracts, &manifest)
            .expect("filtered canonical contract registry")
    })
}

#[expect(
    clippy::expect_used,
    reason = "fixture uses known manifest contract IDs"
)]
fn pinned_contract(id: &str, alias: &str, chain: Chain) -> String {
    let contract = registry()
        .get_by_id(&ContractId::new(id).expect("valid id"))
        .expect("pinned contract");
    format!(
        r#"contract "{alias}" {{
            chain = "{}"
            address = "{}"
            registry_ref = "{id}"
            verified_hash = "{}"
        }}"#,
        chain.slug(),
        contract.address.to_checksum(None),
        contract.codehash,
    )
}

#[expect(clippy::expect_used, reason = "keccak256 always has 32 bytes")]
fn selector_of(sig: &str) -> [u8; 4] {
    let h = keccak256(sig.as_bytes());
    let mut sel = [0_u8; 4];
    sel.copy_from_slice(h.as_slice().get(..4).expect("4-byte selector"));
    sel
}

const fn base_block() -> BlockRef {
    BlockRef {
        chain: Chain::Base,
        number: 25_000_000,
        hash: B256::repeat_byte(0x42),
        parent_hash: B256::repeat_byte(0x41),
        state_root: B256::repeat_byte(0x40),
        timestamp: 1_750_000_000,
    }
}

#[expect(clippy::expect_used, reason = "synthetic strategy compiles cleanly")]
fn strategy_with_venues() -> CompiledStrategy {
    let metarouter = pinned_contract("aero_metarouter_base", "metarouter", Chain::Base);
    let cl_factory = pinned_contract("aero_cl_factory_base", "cl_factory", Chain::Base);
    let cl_pool_impl = pinned_contract("aero_cl_pool_impl_base", "cl_pool_impl", Chain::Base);
    let router02 = pinned_contract(
        "uniswap_v3_swap_router02_base",
        "swap_router02",
        Chain::Base,
    );
    let uni_factory = pinned_contract("uniswap_v3_factory_base", "uni_factory", Chain::Base);
    let weth = pinned_contract("weth_base", "weth", Chain::Base);

    let provider_src = format!(
        r#"
        {metarouter}
        {cl_factory}
        {cl_pool_impl}
        {router02}
        {uni_factory}
        {weth}
        interface "cl_pool" {{ abi = "aero-cl/ICLPool" }}
        interface "uni_pool" {{ abi = "uniswap/UniswapV3Pool" }}

        venue "metarouter" {{
          chains     = ["base"]
          pool_kinds = ["aero_cl"]
          eligibility {{
            pool_registered = cl_factory::isPool(pool.address)
          }}
          twap {{
            call = cl_pool::observe([window, 0])
            pin  = clone_of(contract.cl_pool_impl)
          }}
          batch {{
            target          = contract.metarouter
            selector        = "execute(bytes,bytes[],uint256)"
            forbidden_flags = 128
            payer           = "user"
            command "aero_cl_in" {{
              id        = 0
              role      = "exact_in"
              pool_kind = "aero_cl"
              input     = "(address[],address,uint256,bool)"
              fields    = ["pools", "token_in", "amount_spend", "payer_is_user"]
            }}
            command "balance_check" {{
              id     = 14
              role   = "balance_check"
              input  = "(address,address,uint256)"
              fields = ["asset", "owner", "min_balance"]
            }}
          }}
        }}

        venue "swap_router02" {{
          chains     = ["base"]
          pool_kinds = ["uni_v3"]
          eligibility {{
            pool_registered = uni_pool::factory() == contract.uni_factory
          }}
          per_leg {{
            target = contract.swap_router02
            call   = swap_router02::exactInput({{
              path             = packed_path(uni_pool::token0(), uni_pool::token1(), uni_pool::fee())
              recipient        = zero_address()
              amountIn         = 0
              amountOutMinimum = 0
            }})
            bound "min_received" {{ by = arg("params.amountOutMinimum") }}
            bound "deadline"     {{ by = arg("deadline") }}
          }}
        }}

        venue "wrap" {{
          chains     = ["base"]
          pool_kinds = []
          per_leg {{
            target = contract.weth
            call   = weth::deposit()
          }}
        }}
        "#
    );

    let provider_file =
        SourceFile::new(FileId(1), "protocols/venues/provider.hcl", provider_src).expect("file");
    let compiled_provider =
        compile_provider(&provider_file, registry()).expect("provider compiles");
    let providers =
        ProviderLibrary::from_modules(vec![(String::from("venues"), compiled_provider)]);

    let strat_hcl = format!(
        r#"
        workspace "swap-test" {{
          schema_version = "2.0.0"
          base_currency  = asset.usdc
        }}

        asset "usdc" {{
          chain    = "base"
          address  = "{}"
          decimals = 6
        }}

        account "main" {{
          kind    = "eoa"
          address = "{}"
          chains  = ["base"]
        }}

        risk_mandate "guard" {{
          chains           = ["base"]
          protocols        = ["aero", "uniswap_v3", "weth"]
          max_slippage_bps = 50
          max_drain_bps    = 100
        }}
        "#,
        USDC_BASE.to_checksum(None),
        HOLDER.to_checksum(None),
    );
    let strat_file = SourceFile::new(FileId(0), "strategy.hcl", strat_hcl).expect("strategy file");
    let opts = CompileOptions {
        mode: CompileMode::Check,
        contracts_dir: Some(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts")),
        ..CompileOptions::default()
    };
    let outcome = compile_any(&strat_file, Some(registry()), &opts);
    let mut strategy = match outcome.file {
        Some(CompiledFile::V2(s)) => Some(*s),
        _ => None,
    }
    .expect("strategy v2 compiled");
    strategy.providers = providers;
    strategy
}

fn observed_with_verified_router(contract_ids: &[&str]) -> ObservedState {
    let mut code = BTreeMap::new();
    for id in contract_ids {
        let entry = registry()
            .get_by_id(&ContractId::new(*id).expect("id"))
            .expect("manifest entry");
        code.insert(
            entry.address,
            CodeIdentity::Manifest {
                id: String::from(*id),
                codehash: entry.codehash,
                proxy: None,
            },
        );
    }
    let mut accounts = BTreeMap::new();
    accounts.insert(
        HOLDER,
        AccountObservation {
            nonce: 1,
            native: U256::from(10_u128.pow(18)),
            code: AccountCode::Empty,
            safe: None,
        },
    );
    let mut chains = BTreeMap::new();
    chains.insert(
        Chain::Base,
        ChainObservation {
            block: base_block(),
            base_fee_per_gas: 1_000_000,
            priority_fee_per_gas: 100_000,
            accounts,
            balances: BTreeMap::new(),
            allowances: BTreeMap::new(),
            nft_approvals: BTreeMap::new(),
            code,
            resources: BTreeMap::new(),
            prices: BTreeMap::new(),
            nft_custody: BTreeMap::new(),
            outflows: BTreeMap::new(),
            chain_rules: ChainRulesProbe::default(),
        },
    );
    ObservedState { chains }
}

#[test]
fn command_batch_swap_group_binds_to_swap_batch_spec_with_coverage() {
    let strategy = strategy_with_venues();
    let obs = observed_with_verified_router(&["aero_metarouter_base"]);
    let router_addr = registry()
        .get_by_id(&ContractId::new("aero_metarouter_base").expect("id"))
        .expect("metarouter")
        .address;

    let usdc = AssetId::erc20(Chain::Base, USDC_BASE);
    let aero = AssetId::erc20(Chain::Base, AERO_BASE);
    let slug = PoolKindSlug::new("aero_cl").expect("slug");

    let approve_intent = Intent {
        index: IntentIndex(0),
        kind: IntentKind::Approve(ApprovalSpec {
            token: AERO_BASE,
            spender: router_addr,
            standard: TokenStandard::Erc20,
            amount: U256::from(1_000_000_u64),
        }),
        status: IntentStatus::Executable,
        inputs: Vec::new(),
    };
    let leg_b = Intent {
        index: IntentIndex(2),
        kind: IntentKind::Swap(SwapIntent {
            venue: String::from("metarouter"),
            leg: SwapLegSpec {
                kind: LegKind::Pool {
                    pool_kind: slug.clone(),
                    pools: vec![POOL_CL],
                },
                token_in: aero,
                token_out: usdc,
                amount_in: U256::from(400_000_u64),
                min_out: U256::from(390_000_u64),
            },
            bucket: Some(BucketId(B256::repeat_byte(0x01))),
        }),
        status: IntentStatus::Executable,
        inputs: vec![BucketInput::Earmark {
            key: EarmarkKey {
                chain: Chain::Base,
                tx_hash: B256::repeat_byte(0xaa),
                log_index: 1,
                leg: 0,
                part: 0,
            },
            asset: aero,
            amount: 400_000,
        }],
    };
    let leg_a = Intent {
        index: IntentIndex(1),
        kind: IntentKind::Swap(SwapIntent {
            venue: String::from("metarouter"),
            leg: SwapLegSpec {
                kind: LegKind::Pool {
                    pool_kind: slug,
                    pools: vec![POOL_CL],
                },
                token_in: aero,
                token_out: usdc,
                amount_in: U256::from(600_000_u64),
                min_out: U256::from(590_000_u64),
            },
            bucket: None,
        }),
        status: IntentStatus::Executable,
        inputs: Vec::new(),
    };

    let set = IntentSet {
        intents: vec![approve_intent, leg_a, leg_b],
        buckets: Vec::new(),
        spend_ceilings: BTreeMap::new(),
    };
    let check = BalanceCheckSpec {
        asset: usdc,
        owner: HOLDER,
        min_balance: U256::from(980_000_u64),
    };
    let round = RoundPlan {
        order: vec![IntentIndex(0), IntentIndex(2), IntentIndex(1)],
        bucket_amounts: BTreeMap::new(),
        coupled_increase: BTreeMap::new(),
        swap_groups: vec![SwapGroup {
            venue: String::from("metarouter"),
            legs: vec![IntentIndex(2), IntentIndex(1)],
            checks: vec![check],
        }],
    };

    let mut binder = CallBinder::new(&strategy, &obs, &set, &round, 1_750_000_600);
    assert!(binder.next_batch().is_none());
    let bound = binder.finish().expect("batch swap binds cleanly");
    assert_eq!(bound.blocked, Vec::new());
    assert_eq!(bound.calls.len(), 1);
    assert_eq!(bound.swap_batches.len(), 1);
    assert_eq!(
        bound.order,
        vec![BoundUnit::Call(0), BoundUnit::SwapBatch(0)]
    );

    let batch = bound.swap_batches.first().expect("swap batch");
    assert_eq!(batch.venue.name, "metarouter");
    assert!(matches!(batch.venue.kind, VenueKind::CommandBatch(_)));
    assert_eq!(batch.holder, HOLDER);
    assert_eq!(batch.deadline, 1_750_000_600);
    assert_eq!(batch.checks, vec![check]);
    // Legs are canonically ordered in ascending IntentIndex order (1 then 2).
    assert_eq!(batch.legs.len(), 2);
    assert_eq!(
        batch.legs.first().map(|l| l.amount_in),
        Some(U256::from(600_000_u64))
    );
    assert_eq!(
        batch.legs.get(1).map(|l| l.amount_in),
        Some(U256::from(400_000_u64))
    );
    assert_eq!(
        bound.coverage,
        vec![BoundLegCoverage {
            intent: IntentIndex(2),
            unit: BoundUnit::SwapBatch(0),
            asset: aero,
            amount: U256::from(400_000_u64),
        }]
    );
}

#[test]
fn per_leg_venue_binds_wrapped_multicall_with_bounds_and_pins() {
    let strategy = strategy_with_venues();
    let obs = observed_with_verified_router(&["uniswap_v3_swap_router02_base"]);
    let router_addr = registry()
        .get_by_id(&ContractId::new("uniswap_v3_swap_router02_base").expect("id"))
        .expect("router02")
        .address;

    let usdc = AssetId::erc20(Chain::Base, USDC_BASE);
    let aero = AssetId::erc20(Chain::Base, AERO_BASE);
    let slug = PoolKindSlug::new("uni_v3").expect("slug");

    let approve_intent = Intent {
        index: IntentIndex(0),
        kind: IntentKind::Approve(ApprovalSpec {
            token: AERO_BASE,
            spender: router_addr,
            standard: TokenStandard::Erc20,
            amount: U256::from(500_000_u64),
        }),
        status: IntentStatus::Executable,
        inputs: Vec::new(),
    };
    let swap_intent = Intent {
        index: IntentIndex(1),
        kind: IntentKind::Swap(SwapIntent {
            venue: String::from("swap_router02"),
            leg: SwapLegSpec {
                kind: LegKind::Pool {
                    pool_kind: slug,
                    pools: vec![POOL_UNI],
                },
                token_in: aero,
                token_out: usdc,
                amount_in: U256::from(500_000_u64),
                min_out: U256::from(495_000_u64),
            },
            bucket: None,
        }),
        status: IntentStatus::Executable,
        inputs: Vec::new(),
    };

    let set = IntentSet {
        intents: vec![approve_intent, swap_intent],
        buckets: Vec::new(),
        spend_ceilings: BTreeMap::new(),
    };
    let round = RoundPlan {
        order: vec![IntentIndex(0), IntentIndex(1)],
        bucket_amounts: BTreeMap::new(),
        coupled_increase: BTreeMap::new(),
        swap_groups: vec![SwapGroup {
            venue: String::from("swap_router02"),
            legs: vec![IntentIndex(1)],
            checks: Vec::new(),
        }],
    };

    let deadline = 1_750_000_900_u64;
    let mut binder = CallBinder::new(&strategy, &obs, &set, &round, deadline);
    let path_batch = binder
        .next_batch()
        .expect("packed_path venue must request pool token0/token1/fee reads");
    let token0_sel = selector_of("token0()");
    let token1_sel = selector_of("token1()");
    let fee_sel = selector_of("fee()");
    let path_results: Vec<ReadResult> = path_batch
        .calls
        .iter()
        .map(|c| ReadResult {
            id: c.id,
            outcome: match &c.kind {
                ReadKind::EthCall { target, calldata } if *target == POOL_UNI => {
                    if calldata.as_ref() == token0_sel {
                        ReadOutcome::Returned(Bytes::from(
                            DynSolValue::Address(USDC_BASE).abi_encode(),
                        ))
                    } else if calldata.as_ref() == token1_sel {
                        ReadOutcome::Returned(Bytes::from(
                            DynSolValue::Address(AERO_BASE).abi_encode(),
                        ))
                    } else if calldata.as_ref() == fee_sel {
                        ReadOutcome::Returned(Bytes::from(
                            DynSolValue::Uint(U256::from(500_u32), 24).abi_encode(),
                        ))
                    } else {
                        ReadOutcome::Reverted(Bytes::new())
                    }
                }
                _ => ReadOutcome::Reverted(Bytes::new()),
            },
        })
        .collect();
    binder.ingest(path_results).expect("ingest pool path reads");
    assert!(binder.next_batch().is_none());
    let bound = binder.finish().expect("per-leg swap binds cleanly");
    assert_eq!(bound.blocked, Vec::new());
    assert_eq!(bound.swap_batches, Vec::new());
    assert_eq!(bound.calls.len(), 2);
    assert_eq!(bound.order, vec![BoundUnit::Call(0), BoundUnit::Call(1)]);

    let swap_call = bound.calls.get(1).expect("swap call");
    assert_eq!(swap_call.target, router_addr);
    assert_eq!(swap_call.value, U256::ZERO);
    let multicall_sel = selector_of("multicall(uint256,bytes[])");
    assert!(
        swap_call.calldata.starts_with(&multicall_sel),
        "expected multicall(uint256,bytes[]) wrapper"
    );
    // Decode outer multicall(deadline, [inner]) and verify inner exactInput selector AND
    // byte-for-byte 43-byte Path.sol packed path (tokenIn[20] || u24_be(500)[3] || tokenOut[20]).
    let outer_ty = DynSolType::parse("(uint256,bytes[])").expect("tuple type");
    let decoded = outer_ty
        .abi_decode_params(swap_call.calldata.get(4..).expect("params"))
        .expect("decodes multicall");
    let parts = match decoded {
        DynSolValue::Tuple(parts) => Some(parts),
        _ => None,
    }
    .expect("tuple decoded");
    assert_eq!(
        parts.first(),
        Some(&DynSolValue::Uint(U256::from(deadline), 256))
    );
    let exact_input_sel = selector_of("exactInput((bytes,address,uint256,uint256))");
    let inner_calls = match parts.get(1) {
        Some(DynSolValue::Array(inner)) => Some(inner),
        _ => None,
    }
    .expect("bytes[] decoded");
    let inner_bytes = match inner_calls.first() {
        Some(DynSolValue::Bytes(bytes)) => Some(bytes),
        _ => None,
    }
    .expect("inner call bytes");
    assert!(inner_bytes.starts_with(&exact_input_sel));
    let exact_ty = DynSolType::parse("((bytes,address,uint256,uint256))").expect("exactInput ty");
    let decoded_exact = exact_ty
        .abi_decode_params(inner_bytes.get(4..).expect("exactInput params"))
        .expect("decodes exactInput");
    let inner_fields = match decoded_exact {
        DynSolValue::Tuple(outer_t) => match outer_t.into_iter().next() {
            Some(DynSolValue::Tuple(fields)) => Some(fields),
            _ => None,
        },
        _ => None,
    }
    .expect("exactInput struct tuple");
    let packed_path = match inner_fields.first() {
        Some(DynSolValue::Bytes(b)) => Some(b),
        _ => None,
    }
    .expect("packed path bytes");
    let mut expected_1hop = Vec::with_capacity(43);
    expected_1hop.extend_from_slice(AERO_BASE.as_slice());
    expected_1hop.extend_from_slice(&[0x00, 0x01, 0xf4]);
    expected_1hop.extend_from_slice(USDC_BASE.as_slice());
    assert_eq!(packed_path.len(), 43, "1-hop UniV3 path MUST be 43 bytes");
    assert_eq!(packed_path.as_slice(), expected_1hop.as_slice());

    assert!(swap_call.bounds.iter().any(|b| {
        matches!(
            (&b.kind, &b.by),
            (
                BoundKind::MaxSpent { asset, amount },
                BoundSource::Allowance { approval_call: 0 }
            ) if *asset == aero && *amount == U256::from(500_000_u64)
        )
    }));
    assert!(swap_call.bounds.iter().any(|b| {
        matches!(
            (&b.kind, &b.by),
            (
                BoundKind::MinReceived {
                    asset,
                    amount,
                    class: YieldClass::Market
                },
                BoundSource::Arg { path }
            ) if *asset == usdc
                && *amount == U256::from(495_000_u64)
                && path.as_str() == "params.amountOutMinimum"
        )
    }));
    assert!(swap_call.bounds.iter().any(|b| {
        matches!(
            (&b.kind, &b.by),
            (BoundKind::Deadline { unix }, BoundSource::Arg { path })
                if *unix == deadline && path.as_str() == "deadline"
        )
    }));
    assert_eq!(swap_call.pins.len(), 1);
}

#[test]
fn wrap_native_leg_binds_to_weth_deposit_with_tx_value() {
    let strategy = strategy_with_venues();
    let obs = observed_with_verified_router(&["weth_base"]);
    let weth_addr = registry()
        .get_by_id(&ContractId::new("weth_base").expect("id"))
        .expect("weth_base")
        .address;

    let native_eth = AssetId::native(Chain::Base);
    let weth = AssetId::erc20(Chain::Base, weth_addr);
    let amount = U256::from(250_000_000_000_000_000_u128);

    let wrap_intent = Intent {
        index: IntentIndex(0),
        kind: IntentKind::Swap(SwapIntent {
            venue: String::from("wrap"),
            leg: SwapLegSpec {
                kind: LegKind::WrapNative,
                token_in: native_eth,
                token_out: weth,
                amount_in: amount,
                min_out: amount,
            },
            bucket: None,
        }),
        status: IntentStatus::Executable,
        inputs: Vec::new(),
    };
    let set = IntentSet {
        intents: vec![wrap_intent],
        buckets: Vec::new(),
        spend_ceilings: BTreeMap::new(),
    };
    let round = RoundPlan {
        order: vec![IntentIndex(0)],
        bucket_amounts: BTreeMap::new(),
        coupled_increase: BTreeMap::new(),
        swap_groups: vec![SwapGroup {
            venue: String::from("wrap"),
            legs: vec![IntentIndex(0)],
            checks: Vec::new(),
        }],
    };

    let mut binder = CallBinder::new(&strategy, &obs, &set, &round, 1_750_000_600);
    assert!(binder.next_batch().is_none());
    let bound = binder.finish().expect("wrap native binds cleanly");
    assert_eq!(bound.blocked, Vec::new());
    assert_eq!(bound.swap_batches, Vec::new());
    assert_eq!(bound.calls.len(), 1);
    assert_eq!(bound.order, vec![BoundUnit::Call(0)]);

    let call = bound.calls.first().expect("wrap call");
    assert_eq!(call.target, weth_addr);
    assert_eq!(call.value, amount);
    assert_eq!(call.calldata.as_ref(), &selector_of("deposit()"));
    assert!(call.bounds.iter().any(|b| {
        matches!(
            (&b.kind, &b.by),
            (BoundKind::MaxSpent { asset, amount: a }, BoundSource::TxValue)
                if *asset == native_eth && *a == amount
        )
    }));
    assert!(call.bounds.iter().any(|b| {
        matches!(
            &b.kind,
            BoundKind::MinReceived {
                asset,
                amount: a,
                class: YieldClass::ProtocolRate
            } if *asset == weth && *a == amount
        )
    }));
    assert_eq!(call.pins.len(), 1);
}

#[test]
fn swap_group_blocks_with_e6101_on_failed_router_pin_and_rejects_bad_pool_kind() {
    let strategy = strategy_with_venues();
    // Observation has NO pre-verified router code: binder requests ReadKind::Code for metarouter.
    let obs = observed_with_verified_router(&[]);
    let usdc = AssetId::erc20(Chain::Base, USDC_BASE);
    let aero = AssetId::erc20(Chain::Base, AERO_BASE);

    let swap_intent = Intent {
        index: IntentIndex(0),
        kind: IntentKind::Swap(SwapIntent {
            venue: String::from("metarouter"),
            leg: SwapLegSpec {
                kind: LegKind::Pool {
                    pool_kind: PoolKindSlug::new("aero_cl").expect("slug"),
                    pools: vec![POOL_CL],
                },
                token_in: aero,
                token_out: usdc,
                amount_in: U256::from(100_u64),
                min_out: U256::from(99_u64),
            },
            bucket: None,
        }),
        status: IntentStatus::Executable,
        inputs: Vec::new(),
    };
    let set = IntentSet {
        intents: vec![swap_intent],
        buckets: Vec::new(),
        spend_ceilings: BTreeMap::new(),
    };
    let round = RoundPlan {
        order: vec![IntentIndex(0)],
        bucket_amounts: BTreeMap::new(),
        coupled_increase: BTreeMap::new(),
        swap_groups: vec![SwapGroup {
            venue: String::from("metarouter"),
            legs: vec![IntentIndex(0)],
            checks: Vec::new(),
        }],
    };

    let mut binder = CallBinder::new(&strategy, &obs, &set, &round, 1_750_000_600);
    let batch = binder
        .next_batch()
        .expect("binder must request router code pin");
    let bad_code: Vec<ReadResult> = batch
        .calls
        .iter()
        .map(|c| ReadResult {
            id: c.id,
            outcome: ReadOutcome::Returned(Bytes::from_static(&[0x60, 0x00])),
        })
        .collect();
    binder.ingest(bad_code).expect("ingest");
    assert!(binder.next_batch().is_none());
    let bound = binder.finish().expect("finish produces blocked intent");
    assert_eq!(bound.swap_batches, Vec::new());
    assert_eq!(bound.order, Vec::new());
    assert_eq!(bound.blocked.len(), 1);
    assert_eq!(
        bound.blocked.first().map(|b| (b.0, b.1)),
        Some((IntentIndex(0), DiagCode::E6101))
    );

    // Unsupported pool kind fails closed with UnsupportedPoolKind (E3107).
    let bad_leg = Intent {
        index: IntentIndex(0),
        kind: IntentKind::Swap(SwapIntent {
            venue: String::from("metarouter"),
            leg: SwapLegSpec {
                kind: LegKind::Pool {
                    pool_kind: PoolKindSlug::new("uni_v3").expect("slug"),
                    pools: vec![POOL_UNI],
                },
                token_in: aero,
                token_out: usdc,
                amount_in: U256::from(100_u64),
                min_out: U256::from(99_u64),
            },
            bucket: None,
        }),
        status: IntentStatus::Executable,
        inputs: Vec::new(),
    };
    let bad_set = IntentSet {
        intents: vec![bad_leg],
        buckets: Vec::new(),
        spend_ceilings: BTreeMap::new(),
    };
    let bad_binder = CallBinder::new(&strategy, &obs, &bad_set, &round, 1_750_000_600);
    let err = bad_binder.finish().expect_err("unsupported pool kind");
    assert_eq!(
        err,
        BindError::UnsupportedPoolKind {
            venue: String::from("metarouter"),
            pool_kind: String::from("uni_v3"),
        }
    );
    assert_eq!(err.diag_code(), DiagCode::E3107);
}

#[test]
fn shipped_univ3_provider_encodes_43b_one_hop_66b_two_hop_and_blocks_bad_hops() {
    // Load the verbatim shipped `protocols/uniswap_v3/provider.hcl` module!
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let uni_src = std::fs::read_to_string(repo_root.join("protocols/uniswap_v3/provider.hcl"))
        .expect("read shipped uniswap_v3 provider");
    let uni_file = SourceFile::new(FileId(1), "protocols/uniswap_v3/provider.hcl", uni_src)
        .expect("provider source");
    let compiled_uni = compile_provider(&uni_file, registry()).expect("shipped uni v3 compiles");

    let mut strategy = strategy_with_venues();
    strategy.providers =
        ProviderLibrary::from_modules(vec![(String::from("uniswap_v3"), compiled_uni)]);
    let obs = observed_with_verified_router(&["uniswap_v3_swap_router02_base"]);

    let usdc = AssetId::erc20(Chain::Base, USDC_BASE);
    let aero = AssetId::erc20(Chain::Base, AERO_BASE);
    let slug = PoolKindSlug::new("uni_v3").expect("slug");
    let deadline = 1_750_000_900_u64;

    let token0_sel = selector_of("token0()");
    let token1_sel = selector_of("token1()");
    let fee_sel = selector_of("fee()");

    let decode_packed_path = |calldata: &[u8]| -> Vec<u8> {
        let outer_ty = DynSolType::parse("(uint256,bytes[])").expect("outer");
        let parts = match outer_ty
            .abi_decode_params(calldata.get(4..).expect("params"))
            .expect("decode multicall")
        {
            DynSolValue::Tuple(parts) => Some(parts),
            _ => None,
        }
        .expect("multicall tuple");
        let inners = match parts.get(1) {
            Some(DynSolValue::Array(inners)) => Some(inners),
            _ => None,
        }
        .expect("inner calls");
        let inner = match inners.first() {
            Some(DynSolValue::Bytes(inner)) => Some(inner),
            _ => None,
        }
        .expect("inner call bytes");
        let exact_ty = DynSolType::parse("((bytes,address,uint256,uint256))").expect("exact");
        let outer_t = match exact_ty
            .abi_decode_params(inner.get(4..).expect("exact params"))
            .expect("decode exact")
        {
            DynSolValue::Tuple(outer_t) => Some(outer_t),
            _ => None,
        }
        .expect("exact outer tuple");
        let fields = match outer_t.into_iter().next() {
            Some(DynSolValue::Tuple(fields)) => Some(fields),
            _ => None,
        }
        .expect("exact struct tuple");
        match fields.into_iter().next() {
            Some(DynSolValue::Bytes(path)) => Some(path),
            _ => None,
        }
        .expect("packed path bytes")
    };

    // 1. Two-hop swap: AERO --(fee 3000 = 0x000bb8)--> WETH --(fee 500 = 0x0001f4)--> USDC.
    let two_hop_intent = Intent {
        index: IntentIndex(0),
        kind: IntentKind::Swap(SwapIntent {
            venue: String::from("swap_router02"),
            leg: SwapLegSpec {
                kind: LegKind::Pool {
                    pool_kind: slug.clone(),
                    pools: vec![POOL_UNI, POOL_UNI_HOP2],
                },
                token_in: aero,
                token_out: usdc,
                amount_in: U256::from(1_000_000_u64),
                min_out: U256::from(980_000_u64),
            },
            bucket: None,
        }),
        status: IntentStatus::Executable,
        inputs: Vec::new(),
    };
    let set2 = IntentSet {
        intents: vec![two_hop_intent],
        buckets: Vec::new(),
        spend_ceilings: BTreeMap::new(),
    };
    let round2 = RoundPlan {
        order: vec![IntentIndex(0)],
        bucket_amounts: BTreeMap::new(),
        coupled_increase: BTreeMap::new(),
        swap_groups: vec![SwapGroup {
            venue: String::from("swap_router02"),
            legs: vec![IntentIndex(0)],
            checks: Vec::new(),
        }],
    };
    let mut binder2 = CallBinder::new(&strategy, &obs, &set2, &round2, deadline);
    let batch2 = binder2
        .next_batch()
        .expect("2-hop must request token0/token1/fee for both pools");
    assert_eq!(batch2.calls.len(), 6, "3 reads per pool across 2 hops");
    let ans2: Vec<ReadResult> = batch2
        .calls
        .iter()
        .map(|c| ReadResult {
            id: c.id,
            outcome: match &c.kind {
                ReadKind::EthCall { target, calldata } if *target == POOL_UNI => {
                    if calldata.as_ref() == token0_sel {
                        ReadOutcome::Returned(Bytes::from(
                            DynSolValue::Address(WETH_BASE).abi_encode(),
                        ))
                    } else if calldata.as_ref() == token1_sel {
                        ReadOutcome::Returned(Bytes::from(
                            DynSolValue::Address(AERO_BASE).abi_encode(),
                        ))
                    } else if calldata.as_ref() == fee_sel {
                        ReadOutcome::Returned(Bytes::from(
                            DynSolValue::Uint(U256::from(3_000_u32), 24).abi_encode(),
                        ))
                    } else {
                        ReadOutcome::Reverted(Bytes::new())
                    }
                }
                ReadKind::EthCall { target, calldata } if *target == POOL_UNI_HOP2 => {
                    if calldata.as_ref() == token0_sel {
                        ReadOutcome::Returned(Bytes::from(
                            DynSolValue::Address(WETH_BASE).abi_encode(),
                        ))
                    } else if calldata.as_ref() == token1_sel {
                        ReadOutcome::Returned(Bytes::from(
                            DynSolValue::Address(USDC_BASE).abi_encode(),
                        ))
                    } else if calldata.as_ref() == fee_sel {
                        ReadOutcome::Returned(Bytes::from(
                            DynSolValue::Uint(U256::from(500_u32), 24).abi_encode(),
                        ))
                    } else {
                        ReadOutcome::Reverted(Bytes::new())
                    }
                }
                _ => ReadOutcome::Reverted(Bytes::new()),
            },
        })
        .collect();
    binder2.ingest(ans2).expect("ingest 2-hop reads");
    assert!(binder2.next_batch().is_none());
    let bound2 = binder2.finish().expect("2-hop binds cleanly");
    assert_eq!(bound2.blocked, Vec::new());
    assert_eq!(bound2.calls.len(), 1);
    let path2 = decode_packed_path(bound2.calls.first().expect("call").calldata.as_ref());
    let mut expected_2hop = Vec::with_capacity(66);
    expected_2hop.extend_from_slice(AERO_BASE.as_slice());
    expected_2hop.extend_from_slice(&[0x00, 0x0b, 0xb8]);
    expected_2hop.extend_from_slice(WETH_BASE.as_slice());
    expected_2hop.extend_from_slice(&[0x00, 0x01, 0xf4]);
    expected_2hop.extend_from_slice(USDC_BASE.as_slice());
    assert_eq!(path2.len(), 66, "2-hop UniV3 path MUST be 66 bytes");
    assert_eq!(path2.as_slice(), expected_2hop.as_slice());

    // 2. Disconnected hop (POOL_UNI_HOP2 ends at AERO instead of USDC) -> fail closed E6001!
    let mut binder_bad = CallBinder::new(&strategy, &obs, &set2, &round2, deadline);
    let batch_bad = binder_bad.next_batch().expect("path batch");
    let ans_bad: Vec<ReadResult> = batch_bad
        .calls
        .iter()
        .map(|c| ReadResult {
            id: c.id,
            outcome: match &c.kind {
                ReadKind::EthCall { calldata, .. } if calldata.as_ref() == token0_sel => {
                    ReadOutcome::Returned(Bytes::from(DynSolValue::Address(WETH_BASE).abi_encode()))
                }
                ReadKind::EthCall { calldata, .. } if calldata.as_ref() == token1_sel => {
                    ReadOutcome::Returned(Bytes::from(DynSolValue::Address(AERO_BASE).abi_encode()))
                }
                ReadKind::EthCall { calldata, .. } if calldata.as_ref() == fee_sel => {
                    ReadOutcome::Returned(Bytes::from(
                        DynSolValue::Uint(U256::from(3_000_u32), 24).abi_encode(),
                    ))
                }
                _ => ReadOutcome::Reverted(Bytes::new()),
            },
        })
        .collect();
    binder_bad.ingest(ans_bad).expect("ingest bad hop reads");
    assert!(binder_bad.next_batch().is_none());
    let bound_bad = binder_bad.finish().expect("finish blocks bad hop");
    assert_eq!(bound_bad.calls, Vec::new());
    assert_eq!(
        bound_bad.blocked.first().map(|b| (b.0, b.1)),
        Some((IntentIndex(0), DiagCode::E6001))
    );

    // 3. Single-hop swap against shipped provider -> strictly 43 bytes!
    let one_hop_intent = Intent {
        index: IntentIndex(0),
        kind: IntentKind::Swap(SwapIntent {
            venue: String::from("swap_router02"),
            leg: SwapLegSpec {
                kind: LegKind::Pool {
                    pool_kind: slug,
                    pools: vec![POOL_UNI],
                },
                token_in: aero,
                token_out: usdc,
                amount_in: U256::from(500_000_u64),
                min_out: U256::from(490_000_u64),
            },
            bucket: None,
        }),
        status: IntentStatus::Executable,
        inputs: Vec::new(),
    };
    let set1 = IntentSet {
        intents: vec![one_hop_intent],
        buckets: Vec::new(),
        spend_ceilings: BTreeMap::new(),
    };
    let mut binder1 = CallBinder::new(&strategy, &obs, &set1, &round2, deadline);
    let batch1 = binder1.next_batch().expect("1-hop path batch");
    let ans1: Vec<ReadResult> = batch1
        .calls
        .iter()
        .map(|c| ReadResult {
            id: c.id,
            outcome: match &c.kind {
                ReadKind::EthCall { calldata, .. } if calldata.as_ref() == token0_sel => {
                    ReadOutcome::Returned(Bytes::from(DynSolValue::Address(USDC_BASE).abi_encode()))
                }
                ReadKind::EthCall { calldata, .. } if calldata.as_ref() == token1_sel => {
                    ReadOutcome::Returned(Bytes::from(DynSolValue::Address(AERO_BASE).abi_encode()))
                }
                ReadKind::EthCall { calldata, .. } if calldata.as_ref() == fee_sel => {
                    ReadOutcome::Returned(Bytes::from(
                        DynSolValue::Uint(U256::from(500_u32), 24).abi_encode(),
                    ))
                }
                _ => ReadOutcome::Reverted(Bytes::new()),
            },
        })
        .collect();
    binder1.ingest(ans1).expect("ingest 1-hop");
    assert!(binder1.next_batch().is_none());
    let bound1 = binder1.finish().expect("1-hop binds");
    let path1 = decode_packed_path(bound1.calls.first().expect("call").calldata.as_ref());
    let mut expected_1hop = Vec::with_capacity(43);
    expected_1hop.extend_from_slice(AERO_BASE.as_slice());
    expected_1hop.extend_from_slice(&[0x00, 0x01, 0xf4]);
    expected_1hop.extend_from_slice(USDC_BASE.as_slice());
    assert_eq!(path1.len(), 43, "1-hop UniV3 path MUST be 43 bytes");
    assert_eq!(path1.as_slice(), expected_1hop.as_slice());
}
