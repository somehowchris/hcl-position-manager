use hpm_domain::{ProtocolId, SwapWireAbi};
use hpm_pool_state::{AddressBytes, B256Bytes};
use hpm_protocols::amm_registry::swap_calldata_bytes;

use super::*;

const DEADLINE: u64 = 1_900_000_000;
const STRATEGY_ID: U256 = U256::from_limbs([7, 0, 9, 1]);
const PANCAKE_ROUTER: Address = address!("d9C500DfF816a1Da21A48A732d3498Bf09dc9AEB");
const PANCAKE_PERMIT2: Address = address!("31c2F6fcFf4F8759b3Bd5Bf0e1084A055615c768");

#[test]
fn smardex_router_encodes_the_deployed_signatures_and_scalar_amounts() {
    use hpm_protocols::abi::smardex::{swapExactTokensForTokensCall, swapTokensForExactTokensCall};

    let venue = SwapVenueEncoding::ShiftedDirect {
        router: POOL_B,
        wire_kind: ShiftedWireKind::SmarDex,
    };
    let leg = fixture_leg(venue);
    let swap = encode_swap_leg_call(0, &leg, HOLDER, HOLDER, DEADLINE).unwrap();
    let data = encode_lowering_call_calldata(&swap).unwrap();
    let exact_in = swapExactTokensForTokensCall {
        amountIn: leg.amount_in,
        amountOutMin: leg.min_amount_out,
        path: vec![USDC, WETH],
        to: HOLDER,
        deadline: U256::from(DEADLINE),
    };
    assert_eq!(
        swapExactTokensForTokensCall::SELECTOR,
        [0x38, 0xed, 0x17, 0x39]
    );
    assert_eq!(data, exact_in.abi_encode());
    assert_eq!(
        swapExactTokensForTokensCall::abi_decode_validate(&data)
            .unwrap()
            .amountOutMin,
        leg.min_amount_out
    );
    let returned = leg.min_amount_out.to_be_bytes::<32>();
    assert_eq!(
        swapExactTokensForTokensCall::abi_decode_returns_validate(&returned).unwrap(),
        leg.min_amount_out
    );
    assert_eq!(venue.output_capture(), SwapOutputCapture::Uint256);

    let exact_out = swapTokensForExactTokensCall {
        amountOut: leg.min_amount_out,
        amountInMax: leg.amount_in,
        path: exact_in.path,
        to: HOLDER,
        deadline: U256::from(DEADLINE),
    };
    assert_eq!(
        swapTokensForExactTokensCall::SELECTOR,
        [0x88, 0x03, 0xdb, 0xee]
    );
    let calldata = exact_out.abi_encode();
    assert_eq!(calldata.get(4..36), Some(returned.as_slice()));
    assert_eq!(
        calldata.get(36..68),
        Some(leg.amount_in.to_be_bytes::<32>().as_slice())
    );
    let decoded = swapTokensForExactTokensCall::abi_decode_validate(&calldata).unwrap();
    assert_eq!(
        (decoded.path, decoded.to, decoded.deadline),
        (vec![USDC, WETH], HOLDER, U256::from(DEADLINE))
    );
    assert_eq!(
        swapTokensForExactTokensCall::abi_decode_returns_validate(&returned).unwrap(),
        leg.min_amount_out
    );
}

fn fixture_leg(venue: SwapVenueEncoding) -> SwapBatchLeg {
    SwapBatchLeg {
        pool_address: POOL_A,
        token_in: AssetId::erc20(Chain::Base, USDC),
        token_out: AssetId::erc20(Chain::Base, WETH),
        amount_in: U256::from(1_000u64),
        min_amount_out: U256::from(950u64),
        venue,
    }
}

fn plan_for<'a>(
    legs: &'a [SwapBatchLeg; 1],
    zero_reset_tokens: &'a BTreeSet<(Chain, Address)>,
) -> SwapBatchPlan<'a> {
    let [leg] = legs;
    SwapBatchPlan {
        chain: leg.token_in.chain,
        holder: HOLDER,
        executor: HOLDER,
        token_in: leg.token_in,
        token_out: leg.token_out,
        total_amount_in: leg.amount_in,
        deadline: DEADLINE,
        legs,
        zero_reset_tokens,
    }
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "one fixture covers both Infinity settlement ABIs"
)]
fn infinity_venue(is_bin: bool) -> SwapVenueEncoding {
    let pool_key = PancakeInfinityPoolKey {
        currency0: AddressBytes(USDC.0.0),
        currency1: AddressBytes(WETH.0.0),
        hooks: AddressBytes(POOL_B.0.0),
        pool_manager: AddressBytes(if is_bin {
            address!("C697d2898e0D09264376196696c51D7aBbbAA4a9").0.0
        } else {
            address!("a0FfB9c1CE1Fe56963B0321B32E7A0302114058b").0.0
        }),
        fee: 500,
        parameters: B256Bytes([0x12; 32]),
    };
    if is_bin {
        SwapVenueEncoding::PancakeInfinityBin {
            universal_router: PANCAKE_ROUTER,
            permit2: PANCAKE_PERMIT2,
            pool_key,
        }
    } else {
        SwapVenueEncoding::PancakeInfinityCl {
            universal_router: PANCAKE_ROUTER,
            permit2: PANCAKE_PERMIT2,
            pool_key,
        }
    }
}

#[test]
fn curve_selectors_match_deployed_signatures() {
    for (kind, signature, deployed) in [
        (
            CurveSelectorKind::V1Int128,
            "exchange(int128,int128,uint256,uint256)",
            [0x3d, 0xf0, 0x21, 0x24],
        ),
        (
            CurveSelectorKind::NgReceiver,
            "exchange(int128,int128,uint256,uint256,address)",
            [0xdd, 0xc1, 0xf5, 0x9d],
        ),
        (
            CurveSelectorKind::V2Uint256,
            "exchange(uint256,uint256,uint256,uint256)",
            [0x5b, 0x41, 0xb9, 0x08],
        ),
        (
            CurveSelectorKind::CryptoReceiver,
            "exchange(uint256,uint256,uint256,uint256,address)",
            [0xa6, 0x48, 0x33, 0xa0],
        ),
        (
            CurveSelectorKind::Underlying,
            "exchange_underlying(int128,int128,uint256,uint256)",
            [0xa6, 0x41, 0x7e, 0xd6],
        ),
    ] {
        assert_eq!(
            Some(&kind.selector()),
            keccak256(signature.as_bytes()).0.first_chunk::<4>(),
            "{kind:?}"
        );
        assert_eq!(kind.selector(), deployed, "{kind:?}");
    }
    assert_eq!(
        Some(&AMBIENT_CROC_USER_CMD_SELECTOR),
        keccak256(b"userCmd(uint16,bytes)").0.first_chunk::<4>(),
    );
}

#[test]
fn infinity_cl_and_bin_encode_native_key_actions_and_permit2_settlement()
-> Result<(), SwapBatchError> {
    for (is_bin, action, manager) in [
        (
            false,
            0x06,
            address!("a0FfB9c1CE1Fe56963B0321B32E7A0302114058b"),
        ),
        (
            true,
            0x1c,
            address!("C697d2898e0D09264376196696c51D7aBbbAA4a9"),
        ),
    ] {
        let mut leg = fixture_leg(infinity_venue(is_bin));
        for (token_in, token_out, direction) in [(USDC, WETH, true), (WETH, USDC, false)] {
            leg.token_in = AssetId::erc20(Chain::Base, token_in);
            leg.token_out = AssetId::erc20(Chain::Base, token_out);
            let call = encode_swap_leg_call(0, &leg, HOLDER, HOLDER, DEADLINE)?;
            let swap = (
                (
                    USDC,
                    WETH,
                    POOL_B,
                    manager,
                    Uint::<24, 1>::from(500u32),
                    B256::repeat_byte(0x12),
                ),
                direction,
                1_000u128,
                950u128,
                AlloyBytes::new(),
            )
                .abi_encode();
            let params = vec![
                AlloyBytes::from(swap),
                AlloyBytes::from((token_in, U256::ZERO, true).abi_encode_params()),
                AlloyBytes::from((token_out, HOLDER, U256::ZERO).abi_encode_params()),
            ];
            let expected = executeCall {
                commands: AlloyBytes::from_static(&[0x10]),
                inputs: vec![AlloyBytes::from(
                    (AlloyBytes::from(vec![action, 0x0b, 0x0e]), params).abi_encode_params(),
                )],
                deadline: U256::from(DEADLINE),
            }
            .abi_encode();
            assert_eq!(call.target, PANCAKE_ROUTER);
            assert_eq!(
                expected.first_chunk::<4>(),
                keccak256(b"execute(bytes,bytes[],uint256)")
                    .0
                    .first_chunk::<4>()
            );
            assert_eq!(encode_lowering_call_calldata(&call)?, expected);

            let batch = encode_route_plan_calls(&plan_for(&[leg], &BTreeSet::new()))?;
            let EncodedSwapBatch::DirectHolderSequence {
                approvals,
                permit2_approvals,
                direct_calls,
                ..
            } = batch
            else {
                return Err(SwapBatchError::CalldataEncoding {
                    detail: "Infinity must emit its Permit2 funding calls".to_owned(),
                });
            };
            assert_eq!(
                approvals
                    .first()
                    .map(|approval| (approval.spender, approval.exact_amount)),
                Some((PANCAKE_PERMIT2, leg.amount_in))
            );
            assert_eq!(
                permit2_approvals.first().map(|approval| (
                    approval.permit2,
                    approval.spender,
                    approval.exact_amount
                )),
                Some((PANCAKE_PERMIT2, PANCAKE_ROUTER, leg.amount_in))
            );
            assert_eq!(direct_calls.last(), Some(&call));
        }
    }
    Ok(())
}

#[test]
fn erc20_approval_collection_rejects_public_multicall3_spender() {
    let leg = fixture_leg(SwapVenueEncoding::UniV2 {
        router: MULTICALL3_ADDRESS,
    });
    let expected = SwapBatchError::UnsafePublicMulticall3Approval {
        address: MULTICALL3_ADDRESS,
    };
    assert_eq!(
        collect_exact_approvals(Chain::Base, &[leg], DEADLINE, &BTreeSet::new()),
        Err(expected.clone())
    );
    assert_eq!(
        encode_route_plan_calls(&plan_for(&[leg], &BTreeSet::new())).err(),
        Some(expected)
    );
}

#[test]
fn permit2_approval_collection_rejects_public_multicall3_spender_and_target() {
    let expected = SwapBatchError::UnsafePublicMulticall3Approval {
        address: MULTICALL3_ADDRESS,
    };
    for (router, permit2) in [
        (MULTICALL3_ADDRESS, CANONICAL_PERMIT2_ADDRESS),
        (BALANCER_ROUTER, MULTICALL3_ADDRESS),
    ] {
        let leg = fixture_leg(SwapVenueEncoding::Balancer {
            router,
            pool: BALANCER_POOL,
            permit2,
        });
        assert_eq!(
            collect_exact_approvals(Chain::Base, &[leg], DEADLINE, &BTreeSet::new()),
            Err(expected.clone())
        );
        assert_eq!(
            encode_route_plan_calls(&plan_for(&[leg], &BTreeSet::new())).err(),
            Some(expected.clone())
        );
    }
}

#[test]
fn carbon_zero_strategy_refused() {
    let leg = fixture_leg(SwapVenueEncoding::ShiftedDirect {
        router: POOL_B,
        wire_kind: ShiftedWireKind::Carbon {
            strategy_id: U256::ZERO,
        },
    });
    assert!(matches!(
        encode_route_plan_calls(&plan_for(&[leg], &BTreeSet::new())),
        Err(SwapBatchError::InvalidVenueParams {
            leg_index: 0,
            venue: "shifted_direct",
            ..
        })
    ));
}

#[test]
fn fluid_swap_in_preserves_uint256_bounds_and_both_directions() -> Result<(), SwapBatchError> {
    let mut leg = fixture_leg(SwapVenueEncoding::FluidDex { pool: POOL_A });
    leg.amount_in = U256::from_limbs([42, 0, 1, 0]);
    leg.min_amount_out = U256::from_limbs([17, 0, 1, 0]);
    for (token_in, token_out, swap0to1) in [(USDC, WETH, true), (WETH, USDC, false)] {
        leg.token_in = AssetId::erc20(Chain::Base, token_in);
        leg.token_out = AssetId::erc20(Chain::Base, token_out);
        let call = encode_swap_leg_call(0, &leg, HOLDER, HOLDER, DEADLINE)?;
        assert_eq!(call.target, POOL_A);
        assert_eq!(call.selector, Some(FLUID_DEX_SWAP_IN_SELECTOR));
        assert_eq!(
            Some(&FLUID_DEX_SWAP_IN_SELECTOR),
            keccak256(b"swapIn(bool,uint256,uint256,address)")
                .0
                .first_chunk::<4>()
        );
        assert_eq!(
            encode_lowering_call_calldata(&call)?,
            IFluidDexT1::swapInCall {
                swap0to1,
                amountIn: leg.amount_in,
                amountOutMin: leg.min_amount_out,
                to: HOLDER
            }
            .abi_encode(),
        );
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "exhaustive mapping across SwapWireAbi families"
)]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "tests both values of the lowering direction flag"
)]
fn one_hop_venue(wire: SwapWireAbi, asset_to_share: bool) -> (ProtocolId, SwapVenueEncoding) {
    let curve = |selector_kind| SwapVenueEncoding::CurveExchange {
        pool: CURVE_POOL,
        selector_kind,
        i: 0,
        j: 1,
    };
    match wire {
        SwapWireAbi::UniV2 => (
            ProtocolId::UniswapV2,
            SwapVenueEncoding::UniV2 {
                router: UNIV2_ROUTER,
            },
        ),
        SwapWireAbi::SolidlyV2 => (
            ProtocolId::AerodromeV2,
            SwapVenueEncoding::AeroV2 {
                router: AERO_V2_ROUTER,
                factory: AERO_V2_FACTORY,
                stable: false,
            },
        ),
        SwapWireAbi::UniV3Router02 | SwapWireAbi::UniV3RouterV1 => (
            ProtocolId::UniswapV3,
            SwapVenueEncoding::UniV3 {
                router: UNIV3_ROUTER,
                fee_ppm: 500,
                has_deadline: wire == SwapWireAbi::UniV3RouterV1,
            },
        ),
        SwapWireAbi::SlipstreamCl => (
            ProtocolId::AerodromeSlipstream,
            SwapVenueEncoding::AeroCl {
                router: AERO_CL_ROUTER,
                tick_spacing: 10,
            },
        ),
        SwapWireAbi::AeroMetaRouter => (
            ProtocolId::AeroMetaDex,
            SwapVenueEncoding::AeroMetaRouter {
                router: AERO_CL_ROUTER,
                pool: POOL_A,
                is_cl: asset_to_share,
            },
        ),
        SwapWireAbi::AlgebraV3 => (
            ProtocolId::CamelotV3,
            SwapVenueEncoding::AlgebraV3 { router: POOL_B },
        ),
        SwapWireAbi::UniV4Singleton => (
            ProtocolId::UniswapV4,
            SwapVenueEncoding::UniV4 {
                universal_router: UNIV4_ROUTER,
                currency0: USDC,
                currency1: WETH,
                fee_ppm: 500,
                tick_spacing: 10,
                hooks: Address::ZERO,
            },
        ),
        SwapWireAbi::PancakeInfinity | SwapWireAbi::PancakeInfinityBin => (
            ProtocolId::PancakeSwapInfinity,
            infinity_venue(wire == SwapWireAbi::PancakeInfinityBin),
        ),
        SwapWireAbi::CurveV1Int128 => (
            ProtocolId::CurveStableV1,
            curve(CurveSelectorKind::V1Int128),
        ),
        SwapWireAbi::CurveV2Uint256 => (
            ProtocolId::CurveCryptoSwap,
            curve(CurveSelectorKind::V2Uint256),
        ),
        SwapWireAbi::CurveNgReceiver => (
            ProtocolId::CurveStableSwapNg,
            curve(CurveSelectorKind::NgReceiver),
        ),
        SwapWireAbi::CurveCryptoReceiver => (
            ProtocolId::CurveCryptoSwap,
            curve(CurveSelectorKind::CryptoReceiver),
        ),
        SwapWireAbi::CurveUnderlying => (
            ProtocolId::CurveStableV1,
            curve(CurveSelectorKind::Underlying),
        ),
        SwapWireAbi::BalancerV2Vault => (
            ProtocolId::BalancerV2,
            SwapVenueEncoding::BalancerV2Vault {
                vault: POOL_B,
                pool_id: B256::repeat_byte(0x42),
            },
        ),
        SwapWireAbi::BalancerV3Router => (
            ProtocolId::BalancerV3,
            SwapVenueEncoding::Balancer {
                router: BALANCER_ROUTER,
                pool: BALANCER_POOL,
                permit2: CANONICAL_PERMIT2_ADDRESS,
            },
        ),
        SwapWireAbi::LiquidityBook => (
            ProtocolId::TraderJoeLb,
            SwapVenueEncoding::LiquidityBook {
                router: POOL_B,
                bin_step: 20,
                version: 2,
            },
        ),
        SwapWireAbi::MaverickV2 => (
            ProtocolId::MaverickV2,
            SwapVenueEncoding::MaverickV2 {
                router: POOL_B,
                pool: POOL_A,
            },
        ),
        SwapWireAbi::FluidDex => (
            ProtocolId::FluidDex,
            SwapVenueEncoding::FluidDex { pool: POOL_A },
        ),
        SwapWireAbi::AmbientCroc => (
            ProtocolId::Ambient,
            SwapVenueEncoding::AmbientCroc {
                dex: POOL_B,
                pool_idx: U256::from(420u64),
            },
        ),
        SwapWireAbi::EkuboCore => (
            ProtocolId::Ekubo,
            SwapVenueEncoding::EkuboCore {
                router: POOL_B,
                fee: 0x1234_5678_90ab_cdef,
                tick_spacing: 256,
                extension: Address::ZERO,
            },
        ),
        SwapWireAbi::DodoProxy => (
            ProtocolId::Dodo,
            SwapVenueEncoding::DodoProxy {
                proxy: POOL_B,
                pool: POOL_A,
            },
        ),
        SwapWireAbi::WooFiRouter => (
            ProtocolId::WooFi,
            SwapVenueEncoding::WooFiRouter { router: POOL_B },
        ),
        SwapWireAbi::ShiftedDirect => (
            ProtocolId::SmarDex,
            SwapVenueEncoding::ShiftedDirect {
                router: POOL_B,
                wire_kind: ShiftedWireKind::SmarDex,
            },
        ),
        SwapWireAbi::PendleV4 => (
            ProtocolId::PendleV4,
            SwapVenueEncoding::Pendle {
                router: PENDLE_ROUTER,
                market: PENDLE_MARKET,
                sy_to_pt: asset_to_share,
            },
        ),
        SwapWireAbi::Erc4626Vault => (
            ProtocolId::MetaMorpho,
            SwapVenueEncoding::Erc4626 {
                is_deposit: asset_to_share,
            },
        ),
        SwapWireAbi::ConvexBooster => (
            ProtocolId::Convex,
            SwapVenueEncoding::ConvexBooster {
                booster: POOL_B,
                pid: 42,
                is_deposit: asset_to_share,
            },
        ),
        SwapWireAbi::CowAmmPool => (
            ProtocolId::CowAmm,
            SwapVenueEncoding::ShiftedDirect {
                router: POOL_B,
                wire_kind: ShiftedWireKind::CowAmm,
            },
        ),
    }
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "tests the registry size against the lowering direction flag"
)]
fn assert_calldata_size(
    wire: SwapWireAbi,
    protocol: ProtocolId,
    asset_to_share: bool,
    venue: SwapVenueEncoding,
) -> Result<(), SwapBatchError> {
    let leg = fixture_leg(venue);
    let call = encode_swap_leg_call(0, &leg, HOLDER, HOLDER, DEADLINE)?;
    let actual = encode_lowering_call_calldata(&call)?.len();
    let registry = usize::from(swap_calldata_bytes(wire, protocol, asset_to_share));
    assert_eq!(
        actual, registry,
        "{wire} / {protocol} / asset_to_share={asset_to_share}"
    );
    if wire == SwapWireAbi::UniV2 {
        assert_eq!(actual, 260);
    }
    Ok(())
}

#[test]
fn real_one_hop_calldata_matches_registry_for_every_wire_abi_and_direction()
-> Result<(), SwapBatchError> {
    for wire in SwapWireAbi::ALL {
        for asset_to_share in [false, true] {
            let (protocol, venue) = one_hop_venue(wire, asset_to_share);
            assert_calldata_size(wire, protocol, asset_to_share, venue)?;
        }
    }
    for (protocol, wire_kind) in [
        (ProtocolId::KyberSwapClassic, ShiftedWireKind::KyberDmm),
        (ProtocolId::BancorV3, ShiftedWireKind::BancorV3),
        (
            ProtocolId::CarbonDefi,
            ShiftedWireKind::Carbon {
                strategy_id: STRATEGY_ID,
            },
        ),
    ] {
        assert_calldata_size(
            SwapWireAbi::ShiftedDirect,
            protocol,
            false,
            SwapVenueEncoding::ShiftedDirect {
                router: POOL_B,
                wire_kind,
            },
        )?;
    }
    Ok(())
}

mod settlement {
    use super::*;
    use crate::{
        AtomicityRequirement, CallKind, LoweringError, LoweringPolicy, LoweringRequest,
        MakinaContext, MakinaDispatchSpec, MakinaInstructionMetadata, MakinaInstructionType,
        PostConditionGuardPolicy, SafeErc20ReturnPolicy, WeirollDialect,
        compile_weiroll_program_for_dialect, compute_makina_leaf, compute_slot_index_bitmap,
        decode_weiroll_command_word,
    };
    use hpm_domain::{BlockRef, DiagCode, ExecutionTarget, MakinaDialect, ProgramId};
    use hpm_execution_ir::{LoweredDispatch, LoweredPayload};

    const GUARD: Address = Address::repeat_byte(0x9a);
    const MATH: Address = Address::repeat_byte(0x9b);
    const CONFIG: SwapVmConfig = SwapVmConfig {
        guard: GUARD,
        delta_math: Some(MATH),
    };

    fn request(plan: &SwapBatchPlan<'_>, target: ExecutionTarget) -> LoweringRequest {
        let mut verified_codehashes = BTreeMap::new();
        for address in [plan.executor, GUARD, MATH] {
            verified_codehashes.insert(address, B256::repeat_byte(0xab));
        }
        LoweringRequest {
            bundle_id: 1,
            program_id: ProgramId(B256::repeat_byte(0xab)),
            wave: 0,
            required_boundaries: Vec::new(),
            chain: plan.chain,
            target,
            sender: HOLDER,
            executor: plan.executor,
            target_address: plan.executor,
            native_value: U256::ZERO,
            nonce: 41,
            max_fee_per_gas: 1,
            max_priority_fee_per_gas: 1,
            gas_limit: 1_000_000,
            block_ref: BlockRef {
                chain: plan.chain,
                number: 5,
                hash: B256::repeat_byte(1),
                parent_hash: B256::repeat_byte(2),
                state_root: B256::repeat_byte(3),
                timestamp: 1_799_999_999,
            },
            verified_codehashes,
            verified_impl_codehashes: BTreeMap::new(),
            sealed_code_pins: Vec::new(),
            mandate_hash: B256::repeat_byte(0xff),
            expires_at_unix_secs: plan.deadline,
            atomicity: AtomicityRequirement::AtomicSingleTx,
            calls: Vec::new(),
            post_condition_guard: None,
            makina: None,
        }
    }

    fn policy() -> LoweringPolicy {
        LoweringPolicy {
            post_condition_guard_policy: PostConditionGuardPolicy::AllowUnguardedSequential,
            erc20_return_policy: SafeErc20ReturnPolicy::RecordManifestForPostVerification,
            ..LoweringPolicy::default()
        }
    }

    fn authorize(
        plan: &SwapBatchPlan<'_>,
        dialect: MakinaDialect,
        policy: &LoweringPolicy,
    ) -> Result<LoweringRequest, LoweringError> {
        let program = prepare_vm_swap_batch(plan, CONFIG)?;
        let vm = compile_weiroll_program_for_dialect(
            &program.calls,
            WeirollDialect::MakinaVerifiedVm,
            policy,
        )?;
        let bitmap = compute_slot_index_bitmap(&vm.commitments, vm.state.len())?;
        let mut request = request(plan, ExecutionTarget::Makina { dialect });
        let mut metadata = match dialect {
            MakinaDialect::MediciV1 => MakinaInstructionMetadata::MediciV1,
            MakinaDialect::MakinaCoreV2 => MakinaInstructionMetadata::MakinaCoreV2 {
                position_id: U256::from(1),
                is_debt: false,
                group_id: U256::ZERO,
                instruction_type: MakinaInstructionType::Management,
                affected_tokens: vec![USDC, WETH],
                position_tokens: vec![WETH],
                dispatch: MakinaDispatchSpec::ManagePosition {
                    paired_accounting: None,
                },
            },
            MakinaDialect::MakinaX => {
                let module_address = Address::repeat_byte(0x9c);
                request.target_address = module_address;
                request
                    .verified_codehashes
                    .insert(module_address, B256::repeat_byte(0xab));
                MakinaInstructionMetadata::MakinaX {
                    safe_account: plan.executor,
                    module_address,
                    position_id: U256::from(1),
                    is_debt: false,
                    group_id: U256::ZERO,
                    instruction_type: MakinaInstructionType::Management,
                    affected_tokens: vec![USDC, WETH],
                    position_tokens: vec![WETH],
                    dispatch: MakinaDispatchSpec::ManagePosition {
                        paired_accounting: None,
                    },
                }
            }
        };
        let primary_leaf = compute_makina_leaf(&metadata, &vm.commands, &vm.state, bitmap)?;
        let mut merkle_proof = Vec::new();
        let expected_root = if let MakinaInstructionMetadata::MakinaCoreV2 {
            position_id,
            dispatch: MakinaDispatchSpec::ManagePosition { paired_accounting },
            ..
        } = &mut metadata
        {
            let state = vec![Bytes::from_static(&[0; 32])];
            let state_bitmap = 1u128 << 127;
            let affected_tokens = vec![USDC];
            let position_tokens = vec![plan.legs.last().map_or(WETH, |leg| leg.pool_address)];
            let accounting_leaf = crate::compute_makina_core_v2_leaf(
                *position_id,
                crate::DebtPositionKind::Asset,
                U256::ZERO,
                MakinaInstructionType::Accounting,
                &affected_tokens,
                &position_tokens,
                &[],
                &state,
                state_bitmap,
            )?;
            *paired_accounting = Some(crate::MakinaPairedAccounting {
                group_id: U256::ZERO,
                affected_tokens,
                position_tokens,
                commands: Vec::new(),
                state,
                state_bitmap,
                merkle_proof: vec![primary_leaf],
            });
            merkle_proof.push(accounting_leaf);
            crate::hash_sorted_pair(primary_leaf, accounting_leaf)
        } else {
            primary_leaf
        };
        request.makina = Some(MakinaContext {
            metadata,
            merkle_proof,
            expected_root,
        });
        Ok(request)
    }

    fn assert_vm(plan: &SwapBatchPlan<'_>, policy: &LoweringPolicy) -> Result<(), LoweringError> {
        let sealed = lower_swap_batch_to_weiroll(
            plan,
            CONFIG,
            request(plan, ExecutionTarget::Weiroll),
            policy,
        )?;
        let decoded = crate::executeCall::abi_decode_validate(&sealed.encoded_envelope)
            .map_err(|error| LoweringError::InvalidCallSpec(error.to_string()))?;
        let LoweredPayload::Weiroll { commands, state } = &sealed.bundle.payload else {
            return Err(LoweringError::InvalidCallSpec(
                "Weiroll payload expected".to_owned(),
            ));
        };
        assert_eq!(&decoded.commands, commands);
        assert!(state.len() <= 127);
        assert!(
            decoded
                .state
                .iter()
                .map(AsRef::as_ref)
                .eq(state.iter().map(AsRef::as_ref))
        );
        let mut words = commands.iter().copied();
        while let Some(word) = words.next() {
            let command = decode_weiroll_command_word(word);
            assert_ne!(command.call_kind, CallKind::DelegateCall);
            if command.is_extended() {
                assert!(words.next().is_some());
            }
        }
        let estimate = estimate_swap_batch_envelope(plan, SwapBatchBackend::Weiroll(CONFIG))?;
        assert_eq!(estimate.tx_count, 1);
        assert_eq!(estimate.total_calldata_bytes, sealed.encoded_envelope.len());
        assert!(sealed.bundle.postcondition_commitment.is_some());
        Ok(())
    }

    #[test]
    fn every_registered_wire_lowers_to_guarded_weiroll_and_medici() -> Result<(), LoweringError> {
        let policy = policy();
        let zero = BTreeSet::new();
        for wire in SwapWireAbi::ALL {
            for is_forward in [false, true] {
                let (_, venue) = one_hop_venue(wire, is_forward);
                let legs = [fixture_leg(venue)];
                let plan = plan_for(&legs, &zero);
                assert_vm(&plan, &policy)?;
                let req = authorize(&plan, MakinaDialect::MediciV1, &policy)?;
                let sealed = lower_swap_batch_to_makina(&plan, CONFIG, req, &policy)?;
                assert_eq!(sealed.bundle.payload.dispatch(), LoweredDispatch::MediciV1);
            }
        }
        Ok(())
    }

    #[test]
    fn two_hop_runtime_piping_works_with_word_and_balance_delta_outputs()
    -> Result<(), LoweringError> {
        for wire in [
            SwapWireAbi::UniV3Router02,
            SwapWireAbi::UniV2,
            SwapWireAbi::UniV4Singleton,
            SwapWireAbi::FluidDex,
            SwapWireAbi::CurveNgReceiver,
            SwapWireAbi::BalancerV3Router,
            SwapWireAbi::AmbientCroc,
            SwapWireAbi::ConvexBooster,
        ] {
            let (_, venue) = one_hop_venue(wire, true);
            let first = fixture_leg(venue);
            let deposit = SwapBatchLeg {
                pool_address: POOL_B,
                token_in: first.token_out,
                token_out: AssetId::erc20(Chain::Base, POOL_B),
                amount_in: first.min_amount_out,
                min_amount_out: U256::from(900),
                venue: SwapVenueEncoding::Erc4626 { is_deposit: true },
            };
            let legs = [first, deposit];
            let plan = SwapBatchPlan {
                chain: Chain::Base,
                holder: HOLDER,
                executor: HOLDER,
                token_in: first.token_in,
                token_out: deposit.token_out,
                total_amount_in: first.amount_in,
                deadline: DEADLINE,
                legs: &legs,
                zero_reset_tokens: &BTreeSet::new(),
            };
            let program = prepare_vm_swap_batch(&plan, CONFIG)?;
            let call = program
                .calls
                .iter()
                .find(|c| c.selector == Some(ERC4626_DEPOSIT_SELECTOR))
                .expect("deposit is encoded");
            assert!(
                matches!(call.args.first(), Some(CallArg::RuntimeReturn { .. })),
                "{wire:?}"
            );
            assert_vm(&plan, &policy())?;
        }
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "tests both dialects and their primary and paired proofs"
    )]
    fn split_and_multihop_makina_dispatch_and_proofs() -> Result<(), LoweringError> {
        let first = fixture_leg(SwapVenueEncoding::UniV3 {
            router: UNIV3_ROUTER,
            fee_ppm: 500,
            has_deadline: false,
        });
        let deposit = SwapBatchLeg {
            pool_address: POOL_A,
            token_in: first.token_out,
            token_out: AssetId::erc20(Chain::Base, POOL_A),
            amount_in: first.min_amount_out,
            min_amount_out: U256::from(900),
            venue: SwapVenueEncoding::Erc4626 { is_deposit: true },
        };
        let split = SwapBatchLeg {
            pool_address: POOL_B,
            token_out: deposit.token_out,
            venue: SwapVenueEncoding::UniV2 {
                router: UNIV2_ROUTER,
            },
            ..first
        };
        let legs = [first, deposit, split];
        let plan = SwapBatchPlan {
            chain: Chain::Base,
            holder: HOLDER,
            executor: HOLDER,
            token_in: first.token_in,
            token_out: deposit.token_out,
            total_amount_in: first.amount_in.saturating_add(split.amount_in),
            deadline: DEADLINE,
            legs: &legs,
            zero_reset_tokens: &BTreeSet::new(),
        };
        let policy = policy();
        assert_vm(&plan, &policy)?;
        for dialect in [MakinaDialect::MakinaCoreV2, MakinaDialect::MakinaX] {
            let req = authorize(&plan, dialect, &policy)?;
            let ctx = req.makina.as_ref().expect("authorization");
            let estimate = estimate_swap_batch_envelope(
                &plan,
                SwapBatchBackend::Makina {
                    config: CONFIG,
                    context: ctx,
                },
            )?;
            let sealed = lower_swap_batch_to_makina(&plan, CONFIG, req, &policy)?;
            assert!(matches!(
                sealed.bundle.payload.dispatch(),
                LoweredDispatch::MakinaCaliber {
                    dispatch: Some(_),
                    ..
                }
            ));
            assert_eq!(estimate.total_calldata_bytes, sealed.encoded_envelope.len());

            if dialect == MakinaDialect::MakinaCoreV2 {
                let mut wrong_pair = authorize(&plan, dialect, &policy)?;
                let context = wrong_pair.makina.as_mut().ok_or_else(|| {
                    LoweringError::InvalidCallSpec("missing management authorization".to_owned())
                })?;
                let MakinaInstructionMetadata::MakinaCoreV2 {
                    dispatch:
                        MakinaDispatchSpec::ManagePosition {
                            paired_accounting: Some(paired),
                        },
                    ..
                } = &mut context.metadata
                else {
                    return Err(LoweringError::InvalidCallSpec(
                        "missing paired authorization".to_owned(),
                    ));
                };
                paired.merkle_proof.clear();
                assert!(matches!(
                    lower_swap_batch_to_makina(&plan, CONFIG, wrong_pair, &policy),
                    Err(LoweringError::MerkleRootMismatch {
                        code: DiagCode::E5015,
                        ..
                    })
                ));
            }
            let mut invalid = authorize(&plan, dialect, &policy)?;
            invalid
                .makina
                .as_mut()
                .expect("authorization")
                .merkle_proof
                .push(B256::repeat_byte(0xa1));
            assert!(matches!(
                lower_swap_batch_to_makina(&plan, CONFIG, invalid, &policy),
                Err(LoweringError::MerkleRootMismatch {
                    code: DiagCode::E5015,
                    ..
                })
            ));
            assert!(matches!(
                lower_swap_batch_to_makina(
                    &plan,
                    CONFIG,
                    request(&plan, ExecutionTarget::Makina { dialect }),
                    &policy
                ),
                Err(LoweringError::MakinaAuthorizationMissing {
                    code: DiagCode::E5015
                })
            ));
        }
        Ok(())
    }

    #[test]
    fn holder_seals_single_leg_approval_and_private_checks_consumed_output_locally()
    -> Result<(), LoweringError> {
        let policy = policy();
        let leg = fixture_leg(SwapVenueEncoding::UniV2 {
            router: UNIV2_ROUTER,
        });
        let legs = [leg];
        let zero = BTreeSet::new();
        let plan = plan_for(&legs, &zero);
        let mut request_holder = request(&plan, ExecutionTarget::RawCalldata);
        request_holder.atomicity = AtomicityRequirement::SequentialAllowed;
        let sealed = lower_swap_batch_to_holder(&plan, request_holder, &policy)?;
        let estimate = estimate_swap_batch_envelope(&plan, SwapBatchBackend::DirectHolder)?;
        assert_eq!(estimate.tx_count, 2);
        assert_eq!(estimate.approval_call_count, 1);
        assert!(!estimate.atomic_singleton_eligible);
        assert_eq!(
            sealed
                .bundle
                .transactions
                .first()
                .and_then(|tx| tx.data.first_chunk::<4>()),
            Some(&ERC20_APPROVE_SELECTOR)
        );
        assert_eq!(
            sealed
                .bundle
                .transactions
                .get(1)
                .and_then(|tx| tx.data.first_chunk::<4>()),
            Some(&UNIV2_SWAP_EXACT_TOKENS_SELECTOR)
        );

        let first = SwapBatchLeg {
            venue: SwapVenueEncoding::Erc4626 { is_deposit: true },
            pool_address: WETH,
            ..leg
        };
        let second = SwapBatchLeg {
            token_in: first.token_out,
            token_out: AssetId::erc20(Chain::Base, POOL_B),
            amount_in: first.min_amount_out,
            ..leg
        };
        let route = [first, second];
        let plan = SwapBatchPlan {
            executor: PRIVATE_EXECUTOR,
            token_out: second.token_out,
            legs: &route,
            ..plan
        };
        let encoded = encode_route_plan_calls(&plan)?;
        assert_eq!(encoded.output_floors().len(), 1);
        assert_eq!(
            encoded.output_floors().first().map(|floor| floor.token),
            Some(second.token_out)
        );
        assert_eq!(
            encoded
                .intermediate_checks()
                .first()
                .map(|check| check.token),
            Some(first.token_out)
        );
        let sealed = lower_swap_batch_to_multicall(
            &plan,
            GUARD,
            request(&plan, ExecutionTarget::Multicall3),
            &policy,
        )?;
        let estimate = estimate_swap_batch_envelope(
            &plan,
            SwapBatchBackend::PrivateExecutor { guard: GUARD },
        )?;
        assert_eq!(estimate.total_calldata_bytes, sealed.encoded_envelope.len());
        let LoweredPayload::Multicall3 { calls } = sealed.bundle.payload else {
            return Err(LoweringError::InvalidCallSpec(
                "private batch payload expected".to_owned(),
            ));
        };
        let vault = calls
            .iter()
            .position(|c| c.call_data.first_chunk::<4>() == Some(&ERC4626_DEPOSIT_SELECTOR))
            .expect("deposit call");
        assert_eq!(
            calls
                .get(vault.saturating_add(1))
                .and_then(|call| call.call_data.first_chunk::<4>()),
            Some(&crate::guard::assertSnapshotBalanceDeltasCall::SELECTOR)
        );
        Ok(())
    }

    #[test]
    fn curve_lp_mint_can_fund_a_sidechain_convex_deposit() -> Result<(), LoweringError> {
        let first = fixture_leg(SwapVenueEncoding::CurveLiquidity {
            pool: CURVE_POOL,
            abi: CurveLiquidityAbi::CryptoNg,
            coin_index: 0,
            coin_count: 2,
            is_deposit: true,
        });
        let deposit = SwapBatchLeg {
            pool_address: POOL_B,
            token_in: first.token_out,
            token_out: AssetId::erc20(Chain::Base, POOL_B),
            amount_in: first.min_amount_out,
            min_amount_out: first.min_amount_out,
            venue: SwapVenueEncoding::ConvexSidechainBooster {
                booster: AERO_CL_ROUTER,
                reward_pool: POOL_B,
                pid: 5,
                is_deposit: true,
            },
        };
        let legs = [first, deposit];
        let plan = SwapBatchPlan {
            chain: Chain::Base,
            holder: HOLDER,
            executor: PRIVATE_EXECUTOR,
            token_in: first.token_in,
            token_out: deposit.token_out,
            total_amount_in: first.amount_in,
            deadline: DEADLINE,
            legs: &legs,
            zero_reset_tokens: &BTreeSet::new(),
        };
        assert_vm(&plan, &policy())?;
        let plan = SwapBatchPlan {
            holder: PRIVATE_EXECUTOR,
            ..plan
        };
        let prepared = prepare_vm_swap_batch(&plan, CONFIG)?;
        let snapshot = crate::guard::snapshotBalancesCall::SELECTOR;
        let output_token = erc20_addr(first.token_out, 0)?;
        let mut captured = false;
        for call in &prepared.calls {
            if call.selector == Some(snapshot) {
                let data = encode_lowering_call_calldata(call)?;
                let decoded = crate::guard::snapshotBalancesCall::abi_decode_validate(&data)
                    .map_err(|err| LoweringError::InvalidCallSpec(err.to_string()))?;
                if decoded.tokens.contains(&output_token) {
                    assert!(
                        !captured,
                        "the terminal delta baseline is captured only once"
                    );
                    captured = true;
                }
            } else {
                assert!(
                    captured,
                    "the baseline is captured before the first mutation"
                );
            }
        }
        assert!(captured);
        Ok(())
    }

    #[test]
    fn routed_vm_fails_closed_on_slot_overflow_and_public_multicall() {
        let leg = fixture_leg(SwapVenueEncoding::UniV3 {
            router: UNIV3_ROUTER,
            fee_ppm: 500,
            has_deadline: false,
        });
        let legs = [leg; 20];
        let plan = SwapBatchPlan {
            holder: HOLDER,
            executor: HOLDER,
            chain: Chain::Base,
            token_in: leg.token_in,
            token_out: leg.token_out,
            total_amount_in: leg.amount_in.saturating_mul(U256::from(20)),
            deadline: DEADLINE,
            legs: &legs,
            zero_reset_tokens: &BTreeSet::new(),
        };
        assert!(matches!(
            estimate_swap_batch_envelope(&plan, SwapBatchBackend::Weiroll(CONFIG)),
            Err(LoweringError::StateCapacityExceeded {
                code: DiagCode::E4008,
                ..
            })
        ));
        let public = SwapBatchPlan {
            executor: MULTICALL3_ADDRESS,
            ..plan
        };
        for backend in [
            SwapBatchBackend::DirectHolder,
            SwapBatchBackend::PrivateExecutor { guard: GUARD },
            SwapBatchBackend::Weiroll(CONFIG),
        ] {
            assert!(estimate_swap_batch_envelope(&public, backend).is_err());
        }
    }

    #[test]
    fn closed_form_estimate_matches_materialized_medici_and_direct_holder_bytes()
    -> Result<(), LoweringError> {
        let policy = policy();
        let leg = fixture_leg(SwapVenueEncoding::UniV2 {
            router: UNIV2_ROUTER,
        });
        let legs = [leg];
        let zero = BTreeSet::new();
        let plan = plan_for(&legs, &zero);

        // DirectHolder exact byte sum across sequential transactions.
        let mut req_holder = request(&plan, ExecutionTarget::RawCalldata);
        req_holder.atomicity = AtomicityRequirement::SequentialAllowed;
        let sealed_direct = lower_swap_batch_to_holder(&plan, req_holder, &policy)?;
        let expected_direct_bytes: usize = sealed_direct
            .bundle
            .transactions
            .iter()
            .map(|tx| tx.data.len())
            .sum();
        let est_direct = estimate_swap_batch_envelope(&plan, SwapBatchBackend::DirectHolder)?;
        assert_eq!(
            est_direct.total_calldata_bytes, expected_direct_bytes,
            "DirectHolder closed-form byte estimate must match sum of materialized tx calldatas"
        );

        // MediciV1 exact envelope byte count without Merkle hashing.
        let req_medici = authorize(&plan, MakinaDialect::MediciV1, &policy)?;
        let ctx = req_medici
            .makina
            .as_ref()
            .ok_or_else(|| LoweringError::InvalidCallSpec("missing MediciV1 context".to_owned()))?;
        let est_medici = estimate_swap_batch_envelope(
            &plan,
            SwapBatchBackend::Makina {
                config: CONFIG,
                context: ctx,
            },
        )?;
        let sealed_medici = lower_swap_batch_to_makina(&plan, CONFIG, req_medici, &policy)?;
        assert_eq!(
            est_medici.total_calldata_bytes,
            sealed_medici.encoded_envelope.len(),
            "MediciV1 closed-form byte estimate must match materialized envelope length"
        );
        Ok(())
    }

    #[test]
    fn estimate_swap_batch_envelope_rejects_mismatched_makina_expected_root()
    -> Result<(), LoweringError> {
        // Regression test (A-12): public `estimate_swap_batch_envelope` must enforce Makina
        // Merkle root authorization instead of returning `atomic_singleton_eligible = true` for a
        // mismatched nonzero `expected_root`.
        let policy = policy();
        let leg = fixture_leg(SwapVenueEncoding::UniV2 {
            router: UNIV2_ROUTER,
        });
        let legs = [leg];
        let zero = BTreeSet::new();
        let plan = plan_for(&legs, &zero);

        for dialect in [MakinaDialect::MediciV1, MakinaDialect::MakinaCoreV2] {
            let mut req = authorize(&plan, dialect, &policy)?;
            let ctx = req.makina.as_mut().ok_or_else(|| {
                LoweringError::InvalidCallSpec("missing Makina context".to_owned())
            })?;
            let wrong_root = B256::repeat_byte(0xAA);
            assert_ne!(
                ctx.expected_root, wrong_root,
                "test must use a distinct nonzero expected_root"
            );
            ctx.expected_root = wrong_root;

            let err = estimate_swap_batch_envelope(
                &plan,
                SwapBatchBackend::Makina {
                    config: CONFIG,
                    context: ctx,
                },
            );
            assert!(
                matches!(
                    err,
                    Err(LoweringError::MerkleRootMismatch {
                        expected_root,
                        ..
                    }) if expected_root == wrong_root
                ),
                "estimate_swap_batch_envelope({dialect:?}) must reject mismatched nonzero root with MerkleRootMismatch, got {err:?}"
            );
        }
        Ok(())
    }
}

#[test]
fn dedicated_venue_calls_use_the_verified_wire_shapes() -> Result<(), SwapBatchError> {
    for (venue, signature) in [
        (
            SwapVenueEncoding::CamelotV2 {
                router: POOL_B,
                referrer: Address::ZERO,
            },
            "swapExactTokensForTokensSupportingFeeOnTransferTokens(uint256,uint256,address[],address,address,uint256)",
        ),
        (
            SwapVenueEncoding::MaverickV1 {
                router: POOL_B,
                pool: POOL_A,
                sqrt_price_limit_d18: U256::ZERO,
            },
            "exactInputSingle((address,address,address,address,uint256,uint256,uint256,uint256))",
        ),
        (
            SwapVenueEncoding::KyberElastic {
                router: POOL_B,
                fee: 50,
                limit_sqrt_p: U256::ZERO,
            },
            "swapExactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))",
        ),
        (
            SwapVenueEncoding::LiquidityBookV20 {
                router: POOL_B,
                bin_step: 20,
            },
            "swapExactTokensForTokens(uint256,uint256,uint256[],address[],address,uint256)",
        ),
        (
            SwapVenueEncoding::ConvexSidechainBooster {
                booster: POOL_B,
                reward_pool: WETH,
                pid: 5,
                is_deposit: true,
            },
            "deposit(uint256,uint256)",
        ),
        (
            SwapVenueEncoding::ConvexSidechainBooster {
                booster: POOL_B,
                reward_pool: USDC,
                pid: 5,
                is_deposit: false,
            },
            "withdraw(uint256,bool)",
        ),
        (
            SwapVenueEncoding::ConvexCrvDepositor {
                depositor: POOL_A,
                lock: true,
            },
            "deposit(uint256,bool)",
        ),
        (
            SwapVenueEncoding::CurveLiquidity {
                pool: CURVE_POOL,
                abi: CurveLiquidityAbi::StableLegacy { fixed_coins: 3 },
                coin_index: 1,
                coin_count: 3,
                is_deposit: true,
            },
            "add_liquidity(uint256[3],uint256)",
        ),
        (
            SwapVenueEncoding::CurveLiquidity {
                pool: CURVE_POOL,
                abi: CurveLiquidityAbi::StableNg,
                coin_index: 1,
                coin_count: 3,
                is_deposit: true,
            },
            "add_liquidity(uint256[],uint256,address)",
        ),
        (
            SwapVenueEncoding::CurveLiquidity {
                pool: CURVE_POOL,
                abi: CurveLiquidityAbi::StableNg,
                coin_index: 1,
                coin_count: 3,
                is_deposit: false,
            },
            "remove_liquidity_one_coin(uint256,int128,uint256,address)",
        ),
    ] {
        let call = encode_swap_leg_call(0, &fixture_leg(venue), HOLDER, HOLDER, DEADLINE)?;
        assert_eq!(call.selector, Some(selector_of(signature)), "{venue:?}");
        assert_eq!(call.target, venue.target(POOL_A));
        assert_eq!(
            encode_lowering_call_calldata(&call)?.first_chunk::<4>(),
            Some(&selector_of(signature))
        );
    }
    Ok(())
}

#[test]
fn dodo_funding_uses_the_verified_pull_contract() -> Result<(), SwapBatchError> {
    let legs = [fixture_leg(SwapVenueEncoding::DodoProxyWithFunding {
        proxy: POOL_A,
        pool: POOL_B,
        approval_spender: AERO_CL_ROUTER,
        sell_base: false,
    })];
    let zero = BTreeSet::new();
    let batch = encode_route_plan_calls(&plan_for(&legs, &zero))?;
    let calls = batch.into_calls();
    let approval = build_erc20_approve_call(USDC, AERO_CL_ROUTER, U256::from(1_000u64));
    assert_eq!(calls.first(), Some(&approval));
    assert_eq!(
        calls.last().and_then(|call| call.args.get(5)),
        Some(&static_word(
            b256_u256(U256::from(1u64)),
            CallArgRole::TickOrParam
        ))
    );
    Ok(())
}
