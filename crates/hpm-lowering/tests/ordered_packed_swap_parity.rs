//! Exhaustive ABI byte-for-byte parity and edge-case tests for single-allocation packed swap
//! batch lowering in `v2/ordered.rs` against `alloy_sol_types::SolCall` / `SolValue`.

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, Bytes, U256, address};
use alloy_sol_types::{SolCall, SolValue};
use hpm_domain::{AccountStack, AssetId, BlockRef, Chain, EoaAccount, EoaCode};
use hpm_execution_ir::model::{
    ApprovalSpec, BalanceCheckSpec, BoundCall, CodeIdentity, CommandBatchSpec, CommandField,
    CommandLayout, Envelope, IntentIndex, LegKind, PoolKindSlug, SwapBatchSpec, SwapLegSpec,
    TokenStandard, VenueKind, VenueSpec, YieldClassMap,
};
use hpm_lowering::swap_batch::{
    AERO_METAROUTER_CMD_CL_SWAP_EXACT_IN, AERO_METAROUTER_CMD_V2_SWAP_EXACT_IN,
    AERO_METAROUTER_EXECUTE_SELECTOR,
};
use hpm_lowering::v2::{
    LoweredRound, RoundLoweringError, RoundLoweringRequest, RoundSwapContext, RoundUnit,
    lower_round,
};
use hpm_lowering::{LoweringPolicy, PostConditionGuardPolicy, SafeErc20ReturnPolicy};

mod metarouter_abi {
    use alloy_sol_types::sol;

    sol! {
        function approve(address spender, uint256 amount) external returns (bool);
        struct AeroExactSpend {
            uint8 mode;
            uint256 amount;
        }
        struct AeroSwap {
            address[] pools;
            address tokenIn;
            AeroExactSpend spend;
            bool payerIsUser;
            uint256 minOut;
            address recipient;
        }
        function execute(bytes commands, bytes[] inputs, uint256 deadline) external payable;
    }
}

use metarouter_abi::{AeroExactSpend, AeroSwap, approveCall, executeCall};

const HOLDER: Address = address!("1111111111111111111111111111111111111111");
const ROUTER: Address = address!("68b3465833fb72A70ecDF485E0e4C7bD8665Fc45");
const DEADLINE: u64 = 1_900_000_000;

struct FixtureEnv {
    base_block: BlockRef,
    stack: AccountStack,
    policy: LoweringPolicy,
    shapes: BTreeMap<u16, hpm_execution_ir::model::AbiShape>,
    classes: YieldClassMap,
    code_pins: BTreeMap<Address, CodeIdentity>,
    intents: BTreeMap<u16, Vec<IntentIndex>>,
}

impl FixtureEnv {
    fn new(deadline: u64) -> Self {
        Self {
            base_block: BlockRef {
                chain: Chain::Base,
                number: 64_184_800,
                hash: B256::repeat_byte(0x11),
                parent_hash: B256::repeat_byte(0x10),
                state_root: B256::repeat_byte(0x20),
                timestamp: deadline.saturating_sub(600),
            },
            stack: AccountStack::Eoa(EoaAccount {
                address: HOLDER,
                code: EoaCode::Empty,
            }),
            policy: LoweringPolicy {
                erc20_return_policy: SafeErc20ReturnPolicy::RecordManifestForPostVerification,
                post_condition_guard_policy: PostConditionGuardPolicy::AllowUnguardedSequential,
                ..LoweringPolicy::default()
            },
            shapes: BTreeMap::new(),
            classes: YieldClassMap::default(),
            code_pins: BTreeMap::from([(
                ROUTER,
                CodeIdentity::Manifest {
                    id: "aero".to_owned(),
                    codehash: B256::repeat_byte(0x4d),
                    proxy: None,
                },
            )]),
            intents: BTreeMap::from([(0u16, vec![IntentIndex(99)])]),
        }
    }

    fn lower(
        &self,
        approvals: &[BoundCall],
        batch: &SwapBatchSpec,
        order: &[RoundUnit],
        pre_balances: &BTreeMap<(u16, AssetId), U256>,
        deadline: u64,
    ) -> Result<LoweredRound, RoundLoweringError> {
        let batches = [batch.clone()];
        let req = RoundLoweringRequest {
            stack: &self.stack,
            chain: Chain::Base,
            plan_block: &self.base_block,
            calls: approvals,
            call_shapes: &self.shapes,
            swap_batches: &batches,
            order,
            swap_context: Some(RoundSwapContext {
                code_pins: &self.code_pins,
                pre_balances,
                intents: &self.intents,
            }),
            atomic: None,
            deadline,
            first_nonce: 1,
            mandate_hash: B256::repeat_byte(0x77),
            policy: &self.policy,
            classes: &self.classes,
            projected_native: U256::ZERO,
        };
        lower_round(&req)
    }
}

fn addr(prefix: u8, id: u32) -> Address {
    let mut b = [0u8; 20];
    if let Some(first) = b.first_mut() {
        *first = prefix;
    }
    if let Some(tail) = b.get_mut(16..20) {
        tail.copy_from_slice(&id.to_be_bytes());
    }
    Address::from(b)
}

fn make_layout(id: u8) -> CommandLayout {
    CommandLayout {
        id,
        input: "(address[],address,(uint8,uint256),bool,uint256,address)".to_owned(),
        fields: vec![
            CommandField::Pools,
            CommandField::TokenIn,
            CommandField::AmountSpend,
            CommandField::PayerIsUser,
            CommandField::MinOut,
            CommandField::Recipient,
        ],
    }
}

fn make_venue(slug_cl: &PoolKindSlug, slug_v2: &PoolKindSlug) -> VenueSpec {
    let mut exact_in = BTreeMap::new();
    exact_in.insert(
        slug_cl.clone(),
        make_layout(AERO_METAROUTER_CMD_CL_SWAP_EXACT_IN),
    );
    exact_in.insert(
        slug_v2.clone(),
        make_layout(AERO_METAROUTER_CMD_V2_SWAP_EXACT_IN),
    );
    VenueSpec {
        name: "aero_metarouter".to_owned(),
        chain: Chain::Base,
        pool_kinds: vec![slug_cl.clone(), slug_v2.clone()],
        kind: VenueKind::CommandBatch(CommandBatchSpec {
            target: ROUTER,
            selector: AERO_METAROUTER_EXECUTE_SELECTOR,
            forbidden_flags: 0x80,
            exact_in,
            balance_check: CommandLayout {
                id: 0x0e,
                input: "(address,address,uint256)".to_owned(),
                fields: vec![
                    CommandField::Asset,
                    CommandField::Owner,
                    CommandField::MinBalance,
                ],
            },
            wrap_native: None,
        }),
        eligibility: None,
        twap: None,
        fee_cap: None,
    }
}

fn approval_call(index: u16, token: Address, amount: U256) -> BoundCall {
    let cd = approveCall {
        spender: ROUTER,
        amount,
    }
    .abi_encode();
    BoundCall {
        index,
        chain: Chain::Base,
        intent: IntentIndex(u32::from(index)),
        target: token,
        value: U256::ZERO,
        calldata: Bytes::from(cd),
        bounds: Vec::new(),
        pins: vec![(token, CodeIdentity::Observed(B256::repeat_byte(0x0d)))],
        approval: Some(ApprovalSpec {
            token,
            spender: ROUTER,
            standard: TokenStandard::Erc20,
            amount,
        }),
        verify: Vec::new(),
    }
}

fn oracle_execute_calldata(
    legs: &[(u8, Vec<Address>, Address, U256, U256)],
    checks: &[(Address, Address, U256)],
    deadline: u64,
) -> Vec<u8> {
    let mut commands = Vec::with_capacity(legs.len().saturating_add(checks.len()));
    let mut inputs = Vec::with_capacity(legs.len().saturating_add(checks.len()));
    for (cmd_id, pools, token_in, amount_in, min_out) in legs {
        commands.push(*cmd_id);
        let encoded = AeroSwap {
            pools: pools.clone(),
            tokenIn: *token_in,
            spend: AeroExactSpend {
                mode: 0,
                amount: *amount_in,
            },
            payerIsUser: true,
            minOut: *min_out,
            recipient: HOLDER,
        }
        .abi_encode();
        inputs.push(Bytes::from(encoded));
    }
    for &(asset, owner, min_balance) in checks {
        commands.push(0x0e);
        inputs.push(Bytes::from((asset, owner, min_balance).abi_encode_params()));
    }
    executeCall {
        commands: Bytes::from(commands),
        inputs,
        deadline: U256::from(deadline),
    }
    .abi_encode()
}

fn assert_case_matches_oracle(
    env: &FixtureEnv,
    slug_cl: &PoolKindSlug,
    slug_v2: &PoolKindSlug,
    leg_count: usize,
    distinct_tokens: usize,
    deadline: u64,
) {
    let mut approvals = Vec::with_capacity(distinct_tokens);
    let mut spend_totals = vec![U256::ZERO; distinct_tokens];
    let mut prod_totals = vec![U256::ZERO; distinct_tokens];
    let mut legs = Vec::with_capacity(leg_count);
    let mut oracle_legs = Vec::with_capacity(leg_count);

    for i in 0..leg_count {
        let bucket = i % distinct_tokens;
        let in_token = addr(0x70, u32::try_from(bucket + 1).unwrap_or(1));
        let out_token = addr(0x80, u32::try_from(bucket + 1).unwrap_or(1));
        // Mix wide 256-bit values and small values to verify full big-endian word encoding.
        let amount_in = U256::from_limbs([1000u64 + u64::try_from(i).unwrap_or(0), 0x1234, 0, 0]);
        let min_out = U256::from_limbs([900u64 + u64::try_from(i).unwrap_or(0), 0xabcd, 0, 0]);
        if let Some(s) = spend_totals.get_mut(bucket) {
            *s = s.saturating_add(amount_in);
        }
        if let Some(p) = prod_totals.get_mut(bucket) {
            *p = p.saturating_add(min_out);
        }
        let pool_count = (i % 3) + 1;
        let pools: Vec<Address> = (0..pool_count)
            .map(|p| addr(0x90, u32::try_from(i * 4 + p + 1).unwrap_or(1)))
            .collect();
        let (slug, cmd_id) = if i % 2 == 0 {
            (slug_cl.clone(), AERO_METAROUTER_CMD_CL_SWAP_EXACT_IN)
        } else {
            (slug_v2.clone(), AERO_METAROUTER_CMD_V2_SWAP_EXACT_IN)
        };
        legs.push(SwapLegSpec {
            kind: LegKind::Pool {
                pool_kind: slug,
                pools: pools.clone(),
            },
            token_in: AssetId::erc20(Chain::Base, in_token),
            token_out: AssetId::erc20(Chain::Base, out_token),
            amount_in,
            min_out,
        });
        oracle_legs.push((cmd_id, pools, in_token, amount_in, min_out));
    }

    let mut order = Vec::with_capacity(distinct_tokens + 1);
    let mut checks = Vec::with_capacity(distinct_tokens);
    let mut oracle_checks = Vec::with_capacity(distinct_tokens);
    let mut pre_balances = BTreeMap::new();
    for bucket in 0..distinct_tokens {
        let idx = u16::try_from(bucket).unwrap_or(0);
        let in_token = addr(0x70, u32::try_from(bucket + 1).unwrap_or(1));
        let out_token = addr(0x80, u32::try_from(bucket + 1).unwrap_or(1));
        let spend = spend_totals.get(bucket).copied().unwrap_or(U256::ZERO);
        let prod = prod_totals.get(bucket).copied().unwrap_or(U256::ZERO);
        if !spend.is_zero() {
            approvals.push(approval_call(idx, in_token, spend));
            order.push(RoundUnit::Call(idx));
        }
        if !prod.is_zero() {
            let asset = AssetId::erc20(Chain::Base, out_token);
            checks.push(BalanceCheckSpec {
                asset,
                owner: HOLDER,
                min_balance: prod,
            });
            oracle_checks.push((out_token, HOLDER, prod));
            pre_balances.insert((0u16, asset), U256::ZERO);
        }
    }
    order.push(RoundUnit::SwapBatch(0));

    let batch = SwapBatchSpec {
        holder: HOLDER,
        venue: make_venue(slug_cl, slug_v2),
        deadline,
        legs,
        checks,
    };

    let expected = oracle_execute_calldata(&oracle_legs, &oracle_checks, deadline);
    let lowered = env.lower(&approvals, &batch, &order, &pre_balances, deadline);
    assert!(
        lowered.is_ok(),
        "lower_round must succeed for legs={leg_count}, tokens={distinct_tokens}: {lowered:?}"
    );
    if let Ok(LoweredRound::Eoa(execs)) = lowered
        && let Some(swap_exec) = execs.last()
        && let Envelope::Eoa(tx) = &swap_exec.envelope
    {
        assert_eq!(
            tx.data.as_ref(),
            expected.as_slice(),
            "packed execute calldata mismatch for legs={leg_count}, tokens={distinct_tokens}"
        );
    }
}

#[test]
fn single_alloc_packed_swap_matches_sol_oracle_across_padding_and_multi_pool_boundaries() {
    let Ok(slug_cl) = PoolKindSlug::new("aero_cl") else {
        return;
    };
    let Ok(slug_v2) = PoolKindSlug::new("aero_v2") else {
        return;
    };
    let env = FixtureEnv::new(DEADLINE);
    // Cover commands.len() = 2, 4, 31, 32, 33, 35, 64, 68 (every 32-byte pad boundary)
    // and single-asset (Single) vs multi-asset (Map) AssetTotals paths.
    for &(leg_count, distinct_tokens) in &[
        (1usize, 1usize),
        (2, 2),
        (30, 1),
        (31, 1),
        (32, 1),
        (32, 3),
        (63, 1),
        (64, 4),
    ] {
        assert_case_matches_oracle(
            &env,
            &slug_cl,
            &slug_v2,
            leg_count,
            distinct_tokens,
            DEADLINE,
        );
    }
    let max_env = FixtureEnv::new(u64::MAX);
    assert_case_matches_oracle(&max_env, &slug_cl, &slug_v2, 3, 2, u64::MAX);
}

#[test]
fn zero_check_cycle_matches_sol_oracle() {
    let Ok(slug_cl) = PoolKindSlug::new("aero_cl") else {
        return;
    };
    let Ok(slug_v2) = PoolKindSlug::new("aero_v2") else {
        return;
    };
    let env = FixtureEnv::new(DEADLINE);
    let token_a = addr(0x70, 1);
    let token_b = addr(0x80, 1);
    let amount = U256::from(500u64);
    let pools_a = vec![addr(0x90, 1)];
    let pools_b = vec![addr(0x90, 2)];

    let approvals = vec![
        approval_call(0, token_a, amount),
        approval_call(1, token_b, amount),
    ];
    let order = [
        RoundUnit::Call(0),
        RoundUnit::Call(1),
        RoundUnit::SwapBatch(0),
    ];
    let batch = SwapBatchSpec {
        holder: HOLDER,
        venue: make_venue(&slug_cl, &slug_v2),
        deadline: DEADLINE,
        legs: vec![
            SwapLegSpec {
                kind: LegKind::Pool {
                    pool_kind: slug_cl.clone(),
                    pools: pools_a.clone(),
                },
                token_in: AssetId::erc20(Chain::Base, token_a),
                token_out: AssetId::erc20(Chain::Base, token_b),
                amount_in: amount,
                min_out: amount,
            },
            SwapLegSpec {
                kind: LegKind::Pool {
                    pool_kind: slug_v2.clone(),
                    pools: pools_b.clone(),
                },
                token_in: AssetId::erc20(Chain::Base, token_b),
                token_out: AssetId::erc20(Chain::Base, token_a),
                amount_in: amount,
                min_out: amount,
            },
        ],
        checks: Vec::new(),
    };
    let expected = oracle_execute_calldata(
        &[
            (
                AERO_METAROUTER_CMD_CL_SWAP_EXACT_IN,
                pools_a,
                token_a,
                amount,
                amount,
            ),
            (
                AERO_METAROUTER_CMD_V2_SWAP_EXACT_IN,
                pools_b,
                token_b,
                amount,
                amount,
            ),
        ],
        &[],
        DEADLINE,
    );
    let pre_balances = BTreeMap::new();
    let lowered = env.lower(&approvals, &batch, &order, &pre_balances, DEADLINE);
    assert!(
        lowered.is_ok(),
        "zero-check cycle must succeed: {lowered:?}"
    );
    if let Ok(LoweredRound::Eoa(execs)) = lowered
        && let Some(swap_exec) = execs.last()
        && let Envelope::Eoa(tx) = &swap_exec.envelope
    {
        assert_eq!(tx.data.as_ref(), expected.as_slice());
    }
}

#[test]
fn packed_swap_enforces_aggregate_spend_and_production_bounds_across_all_asset_total_states() {
    let Ok(slug_cl) = PoolKindSlug::new("aero_cl") else {
        return;
    };
    let Ok(slug_v2) = PoolKindSlug::new("aero_v2") else {
        return;
    };
    let env = FixtureEnv::new(DEADLINE);
    let in_a = AssetId::erc20(Chain::Base, addr(0x70, 1));
    let in_b = AssetId::erc20(Chain::Base, addr(0x70, 2));
    let out_a = AssetId::erc20(Chain::Base, addr(0x80, 1));
    let pre_balances = BTreeMap::from([((0u16, out_a), U256::ZERO)]);
    let order = [RoundUnit::SwapBatch(0)];

    let make_leg = |token_in: AssetId, amount_in: U256, min_out: U256| SwapLegSpec {
        kind: LegKind::Pool {
            pool_kind: slug_cl.clone(),
            pools: vec![addr(0x90, 1)],
        },
        token_in,
        token_out: out_a,
        amount_in,
        min_out,
    };

    // Empty -> U256::MAX, Single(same) -> U256::MAX, Single(other) -> U256::MAX, Map -> U256::MAX.
    let spend_max_cases = [
        vec![make_leg(in_a, U256::MAX, U256::from(1u64))],
        vec![
            make_leg(in_a, U256::MAX - U256::from(1u64), U256::from(1u64)),
            make_leg(in_a, U256::from(1u64), U256::from(1u64)),
        ],
        vec![
            make_leg(in_a, U256::from(1u64), U256::from(1u64)),
            make_leg(in_b, U256::MAX, U256::from(1u64)),
        ],
        vec![
            make_leg(in_a, U256::from(1u64), U256::from(1u64)),
            make_leg(in_b, U256::MAX - U256::from(1u64), U256::from(1u64)),
            make_leg(in_b, U256::from(1u64), U256::from(1u64)),
        ],
    ];
    for legs in spend_max_cases {
        let batch = SwapBatchSpec {
            holder: HOLDER,
            venue: make_venue(&slug_cl, &slug_v2),
            deadline: DEADLINE,
            legs,
            checks: vec![BalanceCheckSpec {
                asset: out_a,
                owner: HOLDER,
                min_balance: U256::from(1u64),
            }],
        };
        assert_eq!(
            env.lower(&[], &batch, &order, &pre_balances, DEADLINE),
            Err(RoundLoweringError::InvalidSwapBatch {
                batch: 0,
                reason: "invalid aggregate spend",
            })
        );
    }

    // Productions allow U256::MAX (AllowMax), rejecting only true overflow.
    let max_prod_batch = SwapBatchSpec {
        holder: HOLDER,
        venue: make_venue(&slug_cl, &slug_v2),
        deadline: DEADLINE,
        legs: vec![
            make_leg(in_a, U256::from(1u64), U256::MAX),
            make_leg(in_a, U256::from(1u64), U256::from(1u64)),
        ],
        checks: Vec::new(),
    };
    assert_eq!(
        env.lower(&[], &max_prod_batch, &order, &pre_balances, DEADLINE),
        Err(RoundLoweringError::InvalidSwapBatch {
            batch: 0,
            reason: "invalid aggregate production",
        })
    );
}

#[test]
fn packed_swap_preserves_pool_kind_and_layout_error_precedence() {
    let Ok(slug_cl) = PoolKindSlug::new("aero_cl") else {
        return;
    };
    let Ok(slug_v2) = PoolKindSlug::new("aero_v2") else {
        return;
    };
    let Ok(slug_unknown) = PoolKindSlug::new("uni_v3") else {
        return;
    };
    let env = FixtureEnv::new(DEADLINE);
    let in_a = AssetId::erc20(Chain::Base, addr(0x70, 1));
    let out_a = AssetId::erc20(Chain::Base, addr(0x80, 1));
    let pre_balances = BTreeMap::from([((0u16, out_a), U256::ZERO)]);
    let order = [RoundUnit::SwapBatch(0)];

    // 1. Unknown pool kind absent from venue.exact_in -> "pool kind has no router command"
    let missing_batch = SwapBatchSpec {
        holder: HOLDER,
        venue: make_venue(&slug_cl, &slug_v2),
        deadline: DEADLINE,
        legs: vec![SwapLegSpec {
            kind: LegKind::Pool {
                pool_kind: slug_unknown.clone(),
                pools: vec![addr(0x90, 1)],
            },
            token_in: in_a,
            token_out: out_a,
            amount_in: U256::from(100u64),
            min_out: U256::from(90u64),
        }],
        checks: Vec::new(),
    };
    assert_eq!(
        env.lower(&[], &missing_batch, &order, &pre_balances, DEADLINE),
        Err(RoundLoweringError::InvalidSwapBatch {
            batch: 0,
            reason: "pool kind has no router command",
        })
    );

    // 2. Unknown pool kind present in venue.exact_in -> "unknown MetaRouter pool kind"
    let mut present_venue = make_venue(&slug_cl, &slug_v2);
    if let VenueKind::CommandBatch(ref mut cb) = present_venue.kind {
        cb.exact_in.insert(slug_unknown, make_layout(0x22));
    }
    let unknown_batch = SwapBatchSpec {
        venue: present_venue,
        ..missing_batch
    };
    assert_eq!(
        env.lower(&[], &unknown_batch, &order, &pre_balances, DEADLINE),
        Err(RoundLoweringError::InvalidSwapBatch {
            batch: 0,
            reason: "unknown MetaRouter pool kind",
        })
    );

    // 3. Valid slug present in exact_in but missing from venue.pool_kinds -> "invalid MetaRouter command or leg"
    let mut bad_venue = make_venue(&slug_cl, &slug_v2);
    bad_venue.pool_kinds.retain(|k| k != &slug_cl);
    let bad_layout_batch = SwapBatchSpec {
        holder: HOLDER,
        venue: bad_venue,
        deadline: DEADLINE,
        legs: vec![SwapLegSpec {
            kind: LegKind::Pool {
                pool_kind: slug_cl,
                pools: vec![addr(0x90, 1)],
            },
            token_in: in_a,
            token_out: out_a,
            amount_in: U256::from(100u64),
            min_out: U256::from(90u64),
        }],
        checks: Vec::new(),
    };
    assert_eq!(
        env.lower(&[], &bad_layout_batch, &order, &pre_balances, DEADLINE),
        Err(RoundLoweringError::InvalidSwapBatch {
            batch: 0,
            reason: "invalid MetaRouter command or leg",
        })
    );
}
