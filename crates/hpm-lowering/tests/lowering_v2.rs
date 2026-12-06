//! Schema 2.0.0 lowering for EOA holders (tasks 23.1 to 23.4): the §6.1 EOA column of
//! `assign_enforcement`, the EOA executables of `lower_round`, the executable id and the plan
//! approval digest, and the §6.2 rows of `aave_v3.supply` and `erc4626.vault_position` from
//! synthetic bound calls.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, Bytes, U256, address, b256};
use alloy_sol_types::{SolCall, sol};
use hpm_domain::{
    AccountCode, AccountStack, AssetId, BlockRef, CanonicalWriter, Chain, DiagCode, EoaAccount,
    EoaCode, ExecutableId, IntentId, RunId, SafeAccount, SafePin, SafeVersion,
};
use hpm_execution_ir::model::{
    AbiScalar, AbiShape, AbiValue, ApprovalSpec, ApprovedExecutable, ArgPath, BalanceCheckSpec,
    BoundCall, BoundKind, BoundSource, CodeIdentity, DeclaredBound, EnforcementMode, Envelope,
    EoaTx, FeeCeiling, GuardCheckRef, GuardSection, IntentIndex, MultiSendCall, PerLegSpec,
    PlanApproval, RateKind, ReadBackSpec, SafeExecutable, SafeTx, SealedExecutable, SimOnlyReason,
    StepBound, SwapBatchSpec, TokenStandard, VenueKind, VenueSpec, YieldClass, YieldClassMap,
};
use hpm_execution_ir::{SealedCodePin, SealedProxyExpectation};
use hpm_lowering::v2::{
    ChainSubject, Layering, LoweredRound, PolicyRule, RoundLoweringError, RoundLoweringRequest,
    Unenforceable, approval_allowance, assign_balance_check, assign_enforcement, build_cancel,
    compute_approval_digest, compute_executable_id, lower_round,
};
use hpm_lowering::{DecodedGuardChecks, DecodedGuardDetails, LoweringPolicy};
use proptest::prelude::{ProptestConfig, any, proptest};

const HOLDER: Address = address!("00000000000000000000000000000000000000a0");
const STRANGER: Address = address!("00000000000000000000000000000000000000ee");
const TOKEN: Address = address!("00000000000000000000000000000000000000b1");
const RECEIPT: Address = address!("00000000000000000000000000000000000000b2");
const REWARD: Address = address!("00000000000000000000000000000000000000b3");
const COLLECTION: Address = address!("00000000000000000000000000000000000000b4");
const POOL: Address = address!("00000000000000000000000000000000000000c1");
const VAULT: Address = address!("00000000000000000000000000000000000000c2");
const ROUTER: Address = address!("00000000000000000000000000000000000000c3");
const DISTRIBUTOR: Address = address!("00000000000000000000000000000000000000c4");

const DEADLINE: u64 = 1_794_001_800;
const PLAN_TIMESTAMP: u64 = 1_794_000_000;
const FIRST_NONCE: u64 = 41;

sol! {
    function approve(address spender, uint256 amount) external returns (bool);
    function supply(address asset, uint256 amount, address onBehalfOf, uint16 referralCode) external;
    function withdraw(address asset, uint256 amount, address to) external returns (uint256);
    function deposit(uint256 assets, address receiver) external returns (uint256);
    function mint(uint256 shares, address receiver) external returns (uint256);
    function redeem(uint256 shares, address receiver, address owner) external returns (uint256);
    function claim(address recipient) external;
    function swap(uint256 amountIn, uint256 minOut, address recipient, uint256 deadline) external;
    function poke() external;
    function transfer(address to, uint256 amount) external returns (bool);
    function increaseAllowance(address spender, uint256 addedValue) external returns (bool);
}

/// ERC-4626 `withdraw(uint256,address,address)`, which shares its name with the pool's
/// `withdraw(address,uint256,address)`.
mod vault_exit {
    alloy_sol_types::sol! {
        function withdraw(uint256 assets, address receiver, address owner) external returns (uint256);
    }
}

// ---------------------------------------------------------------- fixtures

const fn erc20(token: Address) -> AssetId {
    AssetId::erc20(Chain::Base, token)
}

#[expect(
    clippy::expect_used,
    reason = "test fixture: every path literal is valid"
)]
fn path(text: &str) -> ArgPath {
    ArgPath::new(text).expect("valid argument path")
}

fn arg(text: &str) -> BoundSource {
    BoundSource::Arg { path: path(text) }
}

const fn declared(kind: BoundKind, by: BoundSource) -> DeclaredBound {
    DeclaredBound { call: 0, kind, by }
}

fn max_spent(token: Address, amount: u64, by: BoundSource) -> DeclaredBound {
    declared(
        BoundKind::MaxSpent {
            asset: erc20(token),
            amount: U256::from(amount),
        },
        by,
    )
}

fn min_received(token: Address, amount: u64, class: YieldClass, by: BoundSource) -> DeclaredBound {
    declared(
        BoundKind::MinReceived {
            asset: erc20(token),
            amount: U256::from(amount),
            class,
        },
        by,
    )
}

const fn recipient(address: Address, by: BoundSource) -> DeclaredBound {
    declared(BoundKind::Recipient { address }, by)
}

fn manifest(id: &str) -> CodeIdentity {
    CodeIdentity::Manifest {
        id: id.to_owned(),
        codehash: B256::repeat_byte(0x4d),
        proxy: None,
    }
}

const fn observed() -> CodeIdentity {
    CodeIdentity::Observed(B256::repeat_byte(0x0b))
}

const fn eoa() -> AccountStack {
    AccountStack::Eoa(EoaAccount {
        address: HOLDER,
        code: EoaCode::Empty,
    })
}

#[expect(
    clippy::expect_used,
    reason = "the test Safe fixture must satisfy account invariants"
)]
fn safe() -> AccountStack {
    let safe = SafeAccount::new(
        SafePin {
            address: address!("00000000000000000000000000000000000000d1"),
            version: SafeVersion::V1_4_1,
            singleton: address!("00000000000000000000000000000000000000d2"),
            singleton_codehash: B256::repeat_byte(0x51),
            proxy_codehash: B256::repeat_byte(0x52),
            owners: BTreeMap::from([(HOLDER, AccountCode::Empty)]),
            threshold: 1,
            tx_guard: Address::ZERO,
            modules: BTreeSet::new(),
            fallback_handler: address!("00000000000000000000000000000000000000d3"),
            nonce: U256::from(7_u8),
        },
        EoaAccount {
            address: HOLDER,
            code: EoaCode::Empty,
        },
    )
    .expect("valid Safe fixture");
    AccountStack::Safe(Box::new(safe))
}

const fn plan_block() -> BlockRef {
    BlockRef {
        chain: Chain::Base,
        number: 64_184_800,
        hash: b256!("1111111111111111111111111111111111111111111111111111111111111111"),
        parent_hash: B256::repeat_byte(0x10),
        state_root: B256::repeat_byte(0x20),
        timestamp: PLAN_TIMESTAMP,
    }
}

fn classes(entries: &[(u16, Address, YieldClass, RateKind)]) -> YieldClassMap {
    YieldClassMap {
        by_call: entries
            .iter()
            .map(|&(call, token, class, rate)| ((call, erc20(token)), (class, rate)))
            .collect(),
    }
}

/// A call to `target` with `calldata`, `bounds` and the target pinned by `pin`.
fn bound_call(
    index: u16,
    target: Address,
    calldata: Vec<u8>,
    bounds: Vec<DeclaredBound>,
    pin: CodeIdentity,
) -> BoundCall {
    BoundCall {
        index,
        chain: Chain::Base,
        intent: IntentIndex(u32::from(index)),
        target,
        value: U256::ZERO,
        calldata: Bytes::from(calldata),
        bounds,
        pins: vec![(target, pin)],
        approval: None,
        verify: Vec::new(),
    }
}

/// `token.approve(spender, amount)` with its approval spec.
fn approve_call(
    index: u16,
    token: Address,
    spender: Address,
    amount: u64,
    standard: TokenStandard,
) -> BoundCall {
    let calldata = approveCall {
        spender,
        amount: U256::from(amount),
    }
    .abi_encode();
    BoundCall {
        approval: Some(ApprovalSpec {
            token,
            spender,
            standard,
            amount: U256::from(amount),
        }),
        ..bound_call(index, token, calldata, Vec::new(), observed())
    }
}

/// Exact parameter `AbiShape` for each test fixture function selector.
fn shape_for_call(call: &BoundCall) -> Option<AbiShape> {
    let field = |name: &str, scalar: AbiScalar| (Some(name.to_owned()), AbiShape::Scalar(scalar));
    let selector = call.calldata.first_chunk::<4>().copied()?;
    let fields = match selector {
        approveCall::SELECTOR => vec![
            field("spender", AbiScalar::Address),
            field("amount", AbiScalar::Uint(256)),
        ],
        supplyCall::SELECTOR => vec![
            field("asset", AbiScalar::Address),
            field("amount", AbiScalar::Uint(256)),
            field("onBehalfOf", AbiScalar::Address),
            field("referralCode", AbiScalar::Uint(16)),
        ],
        withdrawCall::SELECTOR => vec![
            field("asset", AbiScalar::Address),
            field("amount", AbiScalar::Uint(256)),
            field("to", AbiScalar::Address),
        ],
        depositCall::SELECTOR => vec![
            field("assets", AbiScalar::Uint(256)),
            field("receiver", AbiScalar::Address),
        ],
        mintCall::SELECTOR => vec![
            field("shares", AbiScalar::Uint(256)),
            field("receiver", AbiScalar::Address),
        ],
        redeemCall::SELECTOR => vec![
            field("shares", AbiScalar::Uint(256)),
            field("receiver", AbiScalar::Address),
            field("owner", AbiScalar::Address),
        ],
        vault_exit::withdrawCall::SELECTOR => vec![
            field("assets", AbiScalar::Uint(256)),
            field("receiver", AbiScalar::Address),
            field("owner", AbiScalar::Address),
        ],
        claimCall::SELECTOR => vec![field("recipient", AbiScalar::Address)],
        swapCall::SELECTOR => vec![
            field("amountIn", AbiScalar::Uint(256)),
            field("minOut", AbiScalar::Uint(256)),
            field("recipient", AbiScalar::Address),
            field("deadline", AbiScalar::Uint(256)),
        ],
        pokeCall::SELECTOR => Vec::new(),
        transferCall::SELECTOR => vec![
            field("to", AbiScalar::Address),
            field("amount", AbiScalar::Uint(256)),
        ],
        increaseAllowanceCall::SELECTOR => vec![
            field("spender", AbiScalar::Address),
            field("addedValue", AbiScalar::Uint(256)),
        ],
        _ => return None,
    };
    Some(AbiShape::Tuple(fields))
}

/// The step bounds of one call on the EOA holder.
fn assign(call: &BoundCall, classes: &YieldClassMap) -> Result<Vec<StepBound>, RoundLoweringError> {
    let shape = shape_for_call(call);
    assign_enforcement(&eoa(), call, shape.as_ref(), classes, None, DEADLINE)
}

/// The mode the step gives `kind`.
fn mode_of<'a>(bounds: &'a [StepBound], kind: &BoundKind) -> Option<&'a EnforcementMode> {
    bounds.iter().find(|b| &b.bound == kind).map(|b| &b.mode)
}

/// The `E7100` reason of a refusal, if it is one.
const fn unenforceable(
    result: &Result<Vec<StepBound>, RoundLoweringError>,
) -> Option<Unenforceable> {
    match result {
        Err(RoundLoweringError::UnenforceableBound { reason, .. }) => Some(*reason),
        _ => None,
    }
}

const fn sim_only(reason: SimOnlyReason) -> EnforcementMode {
    EnforcementMode::SimulationGateOnly(reason)
}

fn native_arg(call: u16, text: &str) -> EnforcementMode {
    EnforcementMode::NativeArg {
        call,
        path: path(text),
    }
}

const fn engine_deadline() -> BoundKind {
    BoundKind::Deadline { unix: DEADLINE }
}

const fn identity(address: Address, pin: CodeIdentity) -> BoundKind {
    BoundKind::CodeIdentity { address, pin }
}

fn swap_calldata(amount_in: u64, min_out: u64, to: Address, deadline: u64) -> Vec<u8> {
    swapCall {
        amountIn: U256::from(amount_in),
        minOut: U256::from(min_out),
        recipient: to,
        deadline: U256::from(deadline),
    }
    .abi_encode()
}

/// A market swap: spends `TOKEN`, yields `RECEIPT` at a market price.
fn swap_call(index: u16, bounds: Vec<DeclaredBound>) -> BoundCall {
    bound_call(
        index,
        ROUTER,
        swap_calldata(100, 95, HOLDER, DEADLINE),
        bounds,
        observed(),
    )
}

// ---------------------------------------------------------------- 23.1 enforcement

#[test]
fn enforcement_exact_amount_argument_is_native_arg() {
    let call = swap_call(
        3,
        vec![
            max_spent(TOKEN, 100, arg("amountIn")),
            min_received(RECEIPT, 95, YieldClass::Market, arg("minOut")),
            recipient(HOLDER, arg("recipient")),
            declared(BoundKind::Deadline { unix: DEADLINE }, arg("deadline")),
        ],
    );
    let bounds =
        assign(&call, &YieldClassMap::default()).expect("every bound has a native argument");
    let expected = vec![
        StepBound {
            bound: BoundKind::MaxSpent {
                asset: erc20(TOKEN),
                amount: U256::from(100_u8),
            },
            mode: native_arg(3, "amountIn"),
        },
        StepBound {
            bound: BoundKind::MinReceived {
                asset: erc20(RECEIPT),
                amount: U256::from(95_u8),
                class: YieldClass::Market,
            },
            mode: native_arg(3, "minOut"),
        },
        StepBound {
            bound: BoundKind::Recipient { address: HOLDER },
            mode: native_arg(3, "recipient"),
        },
        StepBound {
            bound: engine_deadline(),
            mode: native_arg(3, "deadline"),
        },
        StepBound {
            bound: identity(ROUTER, observed()),
            mode: sim_only(SimOnlyReason::CodeIdentityOnEoa),
        },
    ];
    assert_eq!(
        bounds, expected,
        "declared bounds, then the target's code identity"
    );
}

#[test]
fn enforcement_vacuous_native_bounds_are_refused() {
    let cases = [
        (
            "a min-out of zero",
            swap_call(
                0,
                vec![min_received(RECEIPT, 0, YieldClass::Market, arg("minOut"))],
            ),
            Unenforceable::Vacuous,
        ),
        (
            "a deadline of u64::MAX, the latest a bound holds",
            bound_call(
                0,
                ROUTER,
                swap_calldata(100, 95, HOLDER, u64::MAX),
                vec![declared(
                    BoundKind::Deadline { unix: u64::MAX },
                    arg("deadline"),
                )],
                observed(),
            ),
            Unenforceable::Vacuous,
        ),
        (
            "a deadline before the approval expires",
            bound_call(
                0,
                ROUTER,
                swap_calldata(100, 95, HOLDER, DEADLINE - 1),
                vec![declared(
                    BoundKind::Deadline { unix: DEADLINE - 1 },
                    arg("deadline"),
                )],
                observed(),
            ),
            Unenforceable::DeadlineMismatch,
        ),
        (
            "a deadline after the approval expires",
            bound_call(
                0,
                ROUTER,
                swap_calldata(100, 95, HOLDER, DEADLINE + 1),
                vec![declared(
                    BoundKind::Deadline { unix: DEADLINE + 1 },
                    arg("deadline"),
                )],
                observed(),
            ),
            Unenforceable::Vacuous,
        ),
        (
            "a max spent of u256::MAX",
            swap_call(
                0,
                vec![declared(
                    BoundKind::MaxSpent {
                        asset: erc20(TOKEN),
                        amount: U256::MAX,
                    },
                    arg("amountIn"),
                )],
            ),
            Unenforceable::Vacuous,
        ),
        (
            "a foreign recipient",
            bound_call(
                0,
                ROUTER,
                swap_calldata(100, 95, STRANGER, DEADLINE),
                vec![recipient(STRANGER, arg("recipient"))],
                observed(),
            ),
            Unenforceable::ForeignRecipient,
        ),
    ];
    assert_refused_on_their_own(cases);
}

/// The native argument of a bound is checked against the calldata words: a declared value the
/// bytes do not carry is refused. Until bound calls carry each argument's offset (D9), the
/// value may sit in any word, so the bytes are refused here only because the declared value is
/// absent; with the offset, the word at the argument itself is compared.
#[test]
fn enforcement_native_arguments_must_carry_the_bound() {
    let cases = [
        (
            "a min-out the calldata does not carry",
            swap_call(
                0,
                vec![min_received(RECEIPT, 96, YieldClass::Market, arg("minOut"))],
            ),
            Unenforceable::NotInCalldata,
        ),
        (
            "a deadline word of u256::MAX in the calldata",
            bound_call(
                0,
                ROUTER,
                swapCall {
                    amountIn: U256::from(100_u8),
                    minOut: U256::from(95_u8),
                    recipient: HOLDER,
                    deadline: U256::MAX,
                }
                .abi_encode(),
                vec![declared(engine_deadline(), arg("deadline"))],
                observed(),
            ),
            Unenforceable::NotInCalldata,
        ),
        (
            "a min-out word of zero in the calldata",
            bound_call(
                0,
                ROUTER,
                swap_calldata(100, 0, HOLDER, DEADLINE),
                vec![
                    min_received(RECEIPT, 95, YieldClass::Market, arg("minOut")),
                    declared(engine_deadline(), arg("deadline")),
                ],
                observed(),
            ),
            Unenforceable::NotInCalldata,
        ),
    ];
    assert_refused_on_their_own(cases);
}

/// Each call, assigned alone, is refused with `E7100` for its reason.
fn assert_refused_on_their_own<const N: usize>(cases: [(&str, BoundCall, Unenforceable); N]) {
    for (case, call, reason) in cases {
        let result = assign(&call, &YieldClassMap::default());
        assert_eq!(
            result.as_ref().map_err(RoundLoweringError::diag_code).err(),
            Some(DiagCode::E7100),
            "{case} is E7100"
        );
        assert_eq!(unenforceable(&result), Some(reason), "{case}");
    }
}

#[test]
fn enforcement_router_balance_checks_are_native_checks() {
    let check = BalanceCheckSpec {
        asset: erc20(RECEIPT),
        owner: HOLDER,
        min_balance: U256::from(1_095_u16),
    };
    let pre_balance = U256::from(1_000_u16);
    let bound = assign_balance_check(2, 5, HOLDER, &check, pre_balance, U256::from(95_u8))
        .expect("a holder's balance check is a native check");
    assert_eq!(
        bound,
        StepBound {
            bound: BoundKind::MinReceived {
                asset: erc20(RECEIPT),
                amount: U256::from(95_u8),
                class: YieldClass::Market,
            },
            mode: EnforcementMode::NativeCheck {
                call: 2,
                command: 5
            },
        },
        "the bound carries the guaranteed increase, the mode the check's command"
    );

    let foreign = BalanceCheckSpec {
        owner: STRANGER,
        ..check
    };
    let zero_floor = BalanceCheckSpec {
        min_balance: U256::ZERO,
        ..check
    };
    for (case, spec, pre, min, reason) in [
        (
            "another owner",
            &foreign,
            pre_balance,
            U256::from(95_u8),
            Unenforceable::ForeignRecipient,
        ),
        (
            "a zero minimum",
            &check,
            pre_balance,
            U256::ZERO,
            Unenforceable::Vacuous,
        ),
        (
            "a zero floor",
            &zero_floor,
            pre_balance,
            U256::from(95_u8),
            Unenforceable::FloorBelowBound,
        ),
        (
            "a floor one below the pre-balance plus the minimum",
            &check,
            U256::from(1_001_u16),
            U256::from(95_u8),
            Unenforceable::FloorBelowBound,
        ),
        (
            "a floor at the minimum over a non-zero pre-balance",
            &BalanceCheckSpec {
                min_balance: U256::from(95_u8),
                ..check
            },
            pre_balance,
            U256::from(95_u8),
            Unenforceable::FloorBelowBound,
        ),
        (
            "a pre-balance plus minimum beyond u256",
            &check,
            U256::MAX,
            U256::from(95_u8),
            Unenforceable::FloorBelowBound,
        ),
    ] {
        let refused = assign_balance_check(2, 5, HOLDER, spec, pre, min).map(|b| vec![b]);
        assert_eq!(unenforceable(&refused), Some(reason), "{case}");
    }
}

#[test]
fn enforcement_protocol_rate_on_eoa_only_for_a_fixed_rate_on_a_manifest_target() {
    let receipt_min = min_received(RECEIPT, 98, YieldClass::ProtocolRate, BoundSource::None);
    let on = |pin: CodeIdentity| {
        bound_call(
            1,
            POOL,
            supplyCall {
                asset: TOKEN,
                amount: U256::from(100_u8),
                onBehalfOf: HOLDER,
                referralCode: 0,
            }
            .abi_encode(),
            vec![receipt_min.clone()],
            pin,
        )
    };
    let fixed = classes(&[(1, RECEIPT, YieldClass::ProtocolRate, RateKind::Fixed)]);
    let variable = classes(&[(1, RECEIPT, YieldClass::ProtocolRate, RateKind::Variable)]);

    let bounds = assign(&on(manifest("pool")), &fixed).expect("fixed rate, manifest target");
    assert_eq!(
        mode_of(&bounds, &receipt_min.kind),
        Some(&sim_only(SimOnlyReason::ProtocolRateOnEoa)),
        "a fixed rate on a manifest-pinned target is gate-checked"
    );
    assert_eq!(
        unenforceable(&assign(&on(observed()), &fixed)),
        Some(Unenforceable::TargetNotManifestPinned),
        "a fixed rate needs a manifest-pinned target"
    );
    assert_eq!(
        unenforceable(&assign(&on(manifest("pool")), &variable)),
        Some(Unenforceable::RateNotFixed),
        "a variable rate needs a native argument"
    );
    assert_eq!(
        unenforceable(&assign(&on(manifest("pool")), &YieldClassMap::default())),
        Some(Unenforceable::RateNotFixed),
        "an unclassified yield is not fixed"
    );
    let other_call = classes(&[(2, RECEIPT, YieldClass::ProtocolRate, RateKind::Fixed)]);
    assert_eq!(
        unenforceable(&assign(&on(manifest("pool")), &other_call)),
        Some(Unenforceable::RateNotFixed),
        "a class entry of another call does not apply"
    );
    let mut receipt_pinned = on(observed());
    receipt_pinned.pins.push((RECEIPT, manifest("receipt")));
    assert_eq!(
        unenforceable(&assign(&receipt_pinned, &fixed)),
        Some(Unenforceable::TargetNotManifestPinned),
        "only the call target's own pin counts"
    );
}

#[test]
fn enforcement_deadline_modes_depend_on_the_market_class() {
    let poke = bound_call(
        0,
        DISTRIBUTOR,
        pokeCall {}.abi_encode(),
        Vec::new(),
        observed(),
    );
    let bounds = assign(&poke, &YieldClassMap::default()).expect("a non-market step");
    assert_eq!(
        mode_of(&bounds, &engine_deadline()),
        Some(&sim_only(SimOnlyReason::NoDeadlineArg)),
        "a non-market step without a deadline argument is cancelled at expiry"
    );

    let declared_none = BoundCall {
        bounds: vec![declared(engine_deadline(), BoundSource::None)],
        ..poke.clone()
    };
    let bounds = assign(&declared_none, &YieldClassMap::default()).expect("declared, no argument");
    assert_eq!(
        bounds
            .iter()
            .filter(|b| matches!(b.bound, BoundKind::Deadline { .. }))
            .count(),
        1,
        "a declared deadline replaces the engine's"
    );
    assert_eq!(
        mode_of(&bounds, &engine_deadline()),
        Some(&sim_only(SimOnlyReason::NoDeadlineArg)),
        "a deadline bound without an argument is gate-checked off-market"
    );
    let declared_earlier = BoundCall {
        bounds: vec![declared(
            BoundKind::Deadline {
                unix: DEADLINE - 600,
            },
            BoundSource::None,
        )],
        ..poke.clone()
    };
    assert_eq!(
        unenforceable(&assign(&declared_earlier, &YieldClassMap::default())),
        Some(Unenforceable::DeadlineMismatch),
        "a step cancelled at expiry cannot hold an earlier deadline"
    );

    let market_without = bound_call(
        0,
        ROUTER,
        swap_calldata(100, 95, HOLDER, DEADLINE),
        vec![min_received(RECEIPT, 95, YieldClass::Market, arg("minOut"))],
        observed(),
    );
    assert_eq!(
        unenforceable(&assign(&market_without, &YieldClassMap::default())),
        Some(Unenforceable::MarketNeedsArgument),
        "a market step needs a deadline argument"
    );
    let classified_market = classes(&[(0, RECEIPT, YieldClass::Market, RateKind::Variable)]);
    assert_eq!(
        unenforceable(&assign(&poke, &classified_market)),
        Some(Unenforceable::MarketNeedsArgument),
        "a market yield in the class map makes the step a market step"
    );
}

#[test]
fn enforcement_market_and_recipient_bounds_need_an_argument() {
    let cases = [
        (
            "a market minimum without an argument",
            min_received(RECEIPT, 95, YieldClass::Market, BoundSource::None),
            Unenforceable::MarketNeedsArgument,
        ),
        (
            "a minimum by allowance()",
            min_received(
                RECEIPT,
                95,
                YieldClass::ProtocolRate,
                BoundSource::Allowance { approval_call: 0 },
            ),
            Unenforceable::SourceMismatch,
        ),
        (
            "a recipient without an argument",
            recipient(HOLDER, BoundSource::None),
            Unenforceable::SourceMismatch,
        ),
        (
            "a deadline by tx_value()",
            declared(engine_deadline(), BoundSource::TxValue),
            Unenforceable::SourceMismatch,
        ),
        (
            "a token amount by tx_value()",
            max_spent(TOKEN, 100, BoundSource::TxValue),
            Unenforceable::SourceMismatch,
        ),
        (
            "native value by tx_value(), which has no mode in the model",
            declared(
                BoundKind::MaxSpent {
                    asset: AssetId::native(Chain::Base),
                    amount: U256::from(100_u8),
                },
                BoundSource::TxValue,
            ),
            Unenforceable::TxValueMode,
        ),
        (
            "native value by an argument",
            declared(
                BoundKind::MaxSpent {
                    asset: AssetId::native(Chain::Base),
                    amount: U256::from(100_u8),
                },
                arg("amountIn"),
            ),
            Unenforceable::SourceMismatch,
        ),
    ];
    for (case, bound, reason) in cases {
        let call = swap_call(0, vec![bound, declared(engine_deadline(), arg("deadline"))]);
        assert_eq!(
            unenforceable(&assign(&call, &YieldClassMap::default())),
            Some(reason),
            "{case}"
        );
    }
}

#[test]
fn enforcement_discovered_minimum_has_no_bound() {
    let claim = bound_call(
        0,
        DISTRIBUTOR,
        claimCall { recipient: HOLDER }.abi_encode(),
        vec![
            min_received(REWARD, 0, YieldClass::Discovered, BoundSource::None),
            recipient(HOLDER, arg("recipient")),
        ],
        observed(),
    );
    let bounds = assign(&claim, &YieldClassMap::default()).expect("a harvest");
    assert!(
        bounds
            .iter()
            .all(|b| !matches!(b.bound, BoundKind::MinReceived { .. })),
        "a discovered yield is never a bound"
    );
    assert_eq!(
        mode_of(&bounds, &BoundKind::Recipient { address: HOLDER }),
        Some(&native_arg(0, "recipient")),
        "the claim recipient is in the bytes"
    );
}

#[test]
fn enforcement_code_identity_is_gate_checked_and_every_target_pinned() {
    let mut call = swap_call(0, vec![declared(engine_deadline(), arg("deadline"))]);
    call.pins.push((RECEIPT, manifest("receipt")));
    call.bounds
        .push(declared(identity(ROUTER, observed()), BoundSource::None));
    let bounds = assign(&call, &YieldClassMap::default()).expect("pinned");
    let identities: Vec<&StepBound> = bounds
        .iter()
        .filter(|b| matches!(b.bound, BoundKind::CodeIdentity { .. }))
        .collect();
    assert_eq!(
        identities.len(),
        2,
        "one bound per pinned contract, declared ones deduplicated"
    );
    assert!(
        identities
            .iter()
            .all(|b| b.mode == sim_only(SimOnlyReason::CodeIdentityOnEoa)),
        "code identity on an EOA is gate-checked"
    );

    let conflicting = BoundCall {
        bounds: vec![
            declared(engine_deadline(), arg("deadline")),
            declared(identity(ROUTER, manifest("router")), BoundSource::None),
        ],
        ..call.clone()
    };
    assert_eq!(
        unenforceable(&assign(&conflicting, &YieldClassMap::default())),
        Some(Unenforceable::IdentityConflict),
        "a declared identity must agree with the pin of its address"
    );
    let mut twice_pinned = call.clone();
    twice_pinned.pins.push((RECEIPT, observed()));
    assert_eq!(
        unenforceable(&assign(&twice_pinned, &YieldClassMap::default())),
        Some(Unenforceable::IdentityConflict),
        "one address pinned to two identities"
    );

    call.pins.retain(|(at, _)| *at != ROUTER);
    let refused = assign(&call, &YieldClassMap::default());
    assert_eq!(
        refused,
        Err(RoundLoweringError::UnpinnedTarget {
            call: 0,
            target: ROUTER
        }),
        "a target without a pin has no code identity to check"
    );
    assert_eq!(
        refused.map_err(|e| e.diag_code()).err(),
        Some(DiagCode::E7100),
        "E7100"
    );
}

/// `vault.mint(1000 shares, holder)` at round index `index`, its pull capped by the approval at
/// round index 0.
fn allowance_mint(index: u16) -> BoundCall {
    bound_call(
        index,
        VAULT,
        mintCall {
            shares: U256::from(1_000_u16),
            receiver: HOLDER,
        }
        .abi_encode(),
        vec![max_spent(
            TOKEN,
            1_010,
            BoundSource::Allowance { approval_call: 0 },
        )],
        observed(),
    )
}

/// Lowers each round and asserts its `E7100` reason.
fn assert_rounds_refused<const N: usize>(cases: [(&str, Vec<BoundCall>, Unenforceable); N]) {
    for (case, calls, reason) in cases {
        let refused = Round::new(calls, YieldClassMap::default())
            .lower()
            .map(|_| Vec::new());
        assert_eq!(unenforceable(&refused), Some(reason), "{case}");
    }
}

#[test]
fn enforcement_allowance_caps_max_spent_for_mint() {
    let bounds = assign(&allowance_mint(1), &YieldClassMap::default()).expect("allowance mode");
    let spent = BoundKind::MaxSpent {
        asset: erc20(TOKEN),
        amount: U256::from(1_010_u16),
    };
    assert_eq!(
        mode_of(&bounds, &spent),
        Some(&EnforcementMode::Allowance { approval_call: 0 }),
        "the step's own approval caps what mint can pull"
    );
    Round::new(
        vec![
            approve_call(0, TOKEN, VAULT, 1_010, TokenStandard::Erc20),
            allowance_mint(1),
        ],
        YieldClassMap::default(),
    )
    .lower()
    .expect("an exact approval backs the mode");

    assert_rounds_refused([
        (
            "an approval above the bound",
            vec![
                approve_call(0, TOKEN, VAULT, 1_011, TokenStandard::Erc20),
                allowance_mint(1),
            ],
            Unenforceable::ApprovalExceedsBound,
        ),
        (
            "no approval",
            vec![
                bound_call(
                    0,
                    DISTRIBUTOR,
                    pokeCall {}.abi_encode(),
                    Vec::new(),
                    observed(),
                ),
                allowance_mint(1),
            ],
            Unenforceable::ApprovalMissing,
        ),
        (
            "an approval to another spender",
            vec![
                approve_call(0, TOKEN, ROUTER, 1_010, TokenStandard::Erc20),
                allowance_mint(1),
            ],
            Unenforceable::ApprovalMissing,
        ),
        (
            "an ERC-721 approval, whose second word is a token id",
            vec![
                approve_call(0, TOKEN, VAULT, 1_010, TokenStandard::Erc721),
                allowance_mint(1),
            ],
            Unenforceable::ApprovalMissing,
        ),
    ]);
}

#[test]
fn enforcement_allowance_cap_is_the_allowance_at_the_consumer() {
    let approve = approve_call(0, TOKEN, VAULT, 1_010, TokenStandard::Erc20);
    Round::new(
        vec![
            approve.clone(),
            approve_call(1, TOKEN, POOL, 0, TokenStandard::Erc20),
            allowance_mint(2),
        ],
        YieldClassMap::default(),
    )
    .lower()
    .expect("an approval of another spender in between leaves the allowance alone");
    let token_call = |calldata| bound_call(1, TOKEN, calldata, Vec::new(), observed());
    assert_rounds_refused([
        (
            "a later approval of the same pair",
            vec![
                approve.clone(),
                approve_call(1, TOKEN, VAULT, 5, TokenStandard::Erc20),
                allowance_mint(2),
            ],
            Unenforceable::ApprovalMissing,
        ),
        (
            "a later approval of the same pair labelled ERC-721",
            vec![
                approve.clone(),
                approve_call(1, TOKEN, VAULT, u64::MAX, TokenStandard::Erc721),
                allowance_mint(2),
            ],
            Unenforceable::ApprovalMissing,
        ),
        (
            "an allowance raised between the approval and the mint",
            vec![
                approve.clone(),
                token_call(
                    increaseAllowanceCall {
                        spender: VAULT,
                        addedValue: U256::from(10_u8).pow(U256::from(30_u8)),
                    }
                    .abi_encode(),
                ),
                allowance_mint(2),
            ],
            Unenforceable::AllowanceMayChange,
        ),
        (
            "a transfer of the token between the approval and the mint",
            vec![
                approve,
                token_call(
                    transferCall {
                        to: HOLDER,
                        amount: U256::ZERO,
                    }
                    .abi_encode(),
                ),
                allowance_mint(2),
            ],
            Unenforceable::AllowanceMayChange,
        ),
    ]);
}

#[test]
fn enforcement_priced_yields_need_their_minimum() {
    let market = classes(&[(0, RECEIPT, YieldClass::Market, RateKind::Variable)]);
    let without_minimum = bound_call(
        0,
        ROUTER,
        swap_calldata(100, 0, HOLDER, DEADLINE),
        vec![
            max_spent(TOKEN, 100, arg("amountIn")),
            recipient(HOLDER, arg("recipient")),
            declared(engine_deadline(), arg("deadline")),
        ],
        observed(),
    );
    let refused = assign(&without_minimum, &market);
    assert_eq!(
        refused,
        Err(RoundLoweringError::UnenforceableBound {
            call: 0,
            bound: Box::new(BoundKind::MinReceived {
                asset: erc20(RECEIPT),
                amount: U256::ZERO,
                class: YieldClass::Market,
            }),
            reason: Unenforceable::MissingMinimum,
        }),
        "a market swap without a minimum on an EOA"
    );
    assert_eq!(
        refused.map_err(|e| e.diag_code()).err(),
        Some(DiagCode::E7100),
        "E7100"
    );
    let with = |extra: DeclaredBound| BoundCall {
        bounds: [without_minimum.bounds.clone(), vec![extra]].concat(),
        calldata: Bytes::from(swap_calldata(100, 95, HOLDER, DEADLINE)),
        ..without_minimum.clone()
    };
    for (case, extra) in [
        (
            "a declared discovered class",
            min_received(RECEIPT, 0, YieldClass::Discovered, BoundSource::None),
        ),
        (
            "a declared protocol-rate class",
            min_received(RECEIPT, 95, YieldClass::ProtocolRate, arg("minOut")),
        ),
    ] {
        assert_eq!(
            unenforceable(&assign(&with(extra), &market)),
            Some(Unenforceable::MissingMinimum),
            "{case} does not bound the class map's market yield"
        );
    }
    assign(
        &with(min_received(RECEIPT, 95, YieldClass::Market, arg("minOut"))),
        &market,
    )
    .expect("a market minimum by argument covers it");

    let variable = classes(&[(1, RECEIPT, YieldClass::ProtocolRate, RateKind::Variable)]);
    let deposit = bound_call(
        1,
        VAULT,
        depositCall {
            assets: U256::from(1_000_u16),
            receiver: HOLDER,
        }
        .abi_encode(),
        vec![
            max_spent(TOKEN, 1_000, arg("assets")),
            recipient(HOLDER, arg("receiver")),
        ],
        observed(),
    );
    let round = Round::new(
        vec![
            approve_call(0, TOKEN, VAULT, 1_000, TokenStandard::Erc20),
            deposit,
        ],
        variable,
    );
    assert_eq!(
        unenforceable(&round.lower().map(|_| Vec::new())),
        Some(Unenforceable::MissingMinimum),
        "a variable-rate deposit that declares no minimum is refused all the same"
    );
}

#[test]
fn enforcement_native_value_is_refused_declared_or_not() {
    let pay = BoundCall {
        value: U256::from(10_u8).pow(U256::from(18_u8)),
        ..bound_call(
            0,
            DISTRIBUTOR,
            pokeCall {}.abi_encode(),
            Vec::new(),
            observed(),
        )
    };
    let native_spend = BoundKind::MaxSpent {
        asset: AssetId::native(Chain::Base),
        amount: pay.value,
    };
    assert_eq!(
        assign(&pay, &YieldClassMap::default()),
        Err(RoundLoweringError::UnenforceableBound {
            call: 0,
            bound: Box::new(native_spend.clone()),
            reason: Unenforceable::TxValueMode,
        }),
        "value sent without a declared bound is the engine's native max spent, which has no mode"
    );
    let declared_pay = BoundCall {
        bounds: vec![declared(native_spend, BoundSource::TxValue)],
        ..pay
    };
    assert_eq!(
        unenforceable(&assign(&declared_pay, &YieldClassMap::default())),
        Some(Unenforceable::TxValueMode),
        "declared by tx_value(), the same refusal"
    );
}

#[test]
fn enforcement_refuses_a_safe_stack_and_a_guard_on_an_eoa() {
    let call = bound_call(
        0,
        DISTRIBUTOR,
        pokeCall {}.abi_encode(),
        Vec::new(),
        observed(),
    );
    assert_eq!(
        assign_enforcement(
            &safe(),
            &call,
            None,
            &YieldClassMap::default(),
            None,
            DEADLINE
        ),
        Err(RoundLoweringError::UnsupportedLayering(
            Layering::SafeHolder
        )),
        "Safe stacks are lowered from DS-2a"
    );
    let guard = DecodedGuardDetails {
        summary: DecodedGuardChecks {
            selector: [0; 4],
            min_output_checks: 0,
            health_checks: 0,
            codehash_pins: 0,
            zero_allowance_checks: 0,
            deadline: Some(U256::from(DEADLINE)),
        },
        balance_floors: Vec::new(),
        max_spends: Vec::new(),
        balance_deltas: Vec::new(),
        zero_allowances: Vec::new(),
        aave_health_checks: Vec::new(),
        compound_liquidity_checks: Vec::new(),
        debt_token_caps: Vec::new(),
    };
    let refused = assign_enforcement(
        &eoa(),
        &call,
        None,
        &YieldClassMap::default(),
        Some(&guard),
        DEADLINE,
    );
    assert_eq!(
        refused,
        Err(RoundLoweringError::UnsupportedLayering(
            Layering::GuardOnSequentialHolder
        )),
        "an EOA has no guard"
    );
    assert_eq!(
        refused.map_err(|e| e.diag_code()).err(),
        Some(DiagCode::E1208),
        "E1208"
    );
}

// ---------------------------------------------------------------- 23.3 executable id and approval

/// A sealed EOA executable with one bound of each mode family.
fn sample_executable() -> SealedExecutable {
    let mut executable = SealedExecutable {
        id: ExecutableId(B256::ZERO),
        step: 0,
        chain: Chain::Base,
        envelope: Envelope::Eoa(EoaTx {
            from: HOLDER,
            nonce: 9,
            to: POOL,
            value: U256::ZERO,
            data: Bytes::from_static(&[0x61, 0x7b, 0xa0, 0x37, 0x01]),
        }),
        bounds: vec![
            StepBound {
                bound: BoundKind::MaxSpent {
                    asset: erc20(TOKEN),
                    amount: U256::from(100_u8),
                },
                mode: native_arg(0, "amount"),
            },
            StepBound {
                bound: engine_deadline(),
                mode: sim_only(SimOnlyReason::NoDeadlineArg),
            },
        ],
        code_pins: Vec::new(),
        gas_ceiling: 0,
        deadline: DEADLINE,
        verify: Vec::new(),
        intents: vec![IntentIndex(0)],
    };
    executable.id = compute_executable_id(&executable, &plan_block());
    executable
}

const fn eoa_tx(executable: &mut SealedExecutable) -> Option<&mut EoaTx> {
    match &mut executable.envelope {
        Envelope::Eoa(tx) => Some(tx),
        Envelope::Safe(_) => None,
    }
}

#[test]
fn seal_executable_id_excludes_gas_and_bookkeeping() {
    let mut changed = sample_executable();
    let id = compute_executable_id(&changed, &plan_block());
    changed.gas_ceiling = 1_250_000;
    changed.step = 3;
    changed.intents = vec![IntentIndex(5), IntentIndex(6)];
    changed.verify = vec![ReadBackSpec {
        name: "n".to_owned(),
        target: POOL,
        calldata: Bytes::new(),
        expect: AbiValue::Bool(true),
        reason: "r".to_owned(),
    }];
    changed.id = ExecutableId(B256::repeat_byte(0xff));
    assert_eq!(
        compute_executable_id(&changed, &plan_block()),
        id,
        "gas ceiling, step index, intents, read-backs and the stored id are not committed"
    );
}

#[test]
fn seal_executable_id_commits_bytes_nonce_bounds_pins_and_block() {
    let base = sample_executable();
    let id = compute_executable_id(&base, &plan_block());
    let mut variants: Vec<(&str, SealedExecutable, BlockRef)> = Vec::new();
    let mut push = |name: &'static str, edit: fn(&mut SealedExecutable, &mut BlockRef)| {
        let mut executable = base.clone();
        let mut block = plan_block();
        edit(&mut executable, &mut block);
        variants.push((name, executable, block));
    };
    push("calldata", |e, _| {
        if let Some(tx) = eoa_tx(e) {
            tx.data = Bytes::from_static(&[0x61, 0x7b, 0xa0, 0x37, 0x02]);
        }
    });
    push("nonce", |e, _| {
        if let Some(tx) = eoa_tx(e) {
            tx.nonce = 10;
        }
    });
    push("value", |e, _| {
        if let Some(tx) = eoa_tx(e) {
            tx.value = U256::from(1_u8);
        }
    });
    push("target", |e, _| {
        if let Some(tx) = eoa_tx(e) {
            tx.to = VAULT;
        }
    });
    push("sender", |e, _| {
        if let Some(tx) = eoa_tx(e) {
            tx.from = STRANGER;
        }
    });
    push("chain", |e, _| e.chain = Chain::Optimism);
    push("deadline", |e, _| e.deadline = DEADLINE - 1);
    push("bound amount", |e, _| {
        e.bounds = vec![StepBound {
            bound: BoundKind::MaxSpent {
                asset: erc20(TOKEN),
                amount: U256::from(101_u8),
            },
            mode: native_arg(0, "amount"),
        }];
    });
    push("bound mode", |e, _| {
        e.bounds = vec![StepBound {
            bound: BoundKind::MaxSpent {
                asset: erc20(TOKEN),
                amount: U256::from(100_u8),
            },
            mode: EnforcementMode::Allowance { approval_call: 0 },
        }];
    });
    push("guard mode", |e, _| {
        e.bounds = vec![StepBound {
            bound: engine_deadline(),
            mode: EnforcementMode::BatchGuard {
                guard_call: 2,
                check: GuardCheckRef {
                    section: GuardSection::Deadline,
                    index: 0,
                },
            },
        }];
    });
    push("code pin", |e, _| {
        e.code_pins = vec![SealedCodePin {
            address: POOL,
            expected_runtime_codehash: B256::repeat_byte(0x4d),
            invoked_selectors: vec![[0x61, 0x7b, 0xa0, 0x37]],
            proxy: SealedProxyExpectation::None,
        }];
    });
    push("code identity", |e, _| {
        e.bounds.push(StepBound {
            bound: identity(POOL, manifest("pool")),
            mode: sim_only(SimOnlyReason::CodeIdentityOnEoa),
        });
    });
    push("plan block number", |_, b| b.number += 1);
    push("plan block hash", |_, b| b.hash = B256::repeat_byte(0x12));
    let mut seen = BTreeSet::from([id]);
    for (name, executable, block) in &variants {
        let changed = compute_executable_id(executable, block);
        assert_ne!(changed, id, "the id commits the {name}");
        assert!(seen.insert(changed), "the {name} variant has its own id");
    }
}

#[test]
fn seal_executable_id_golden() {
    let id = sample_executable().id;
    let mut w = CanonicalWriter::new("hpm.dev/v2/executable/eoa");
    w.write_u64(8453)
        .write_address(HOLDER)
        .write_u64(9)
        .write_address(POOL)
        .write_u256(U256::ZERO)
        .write_bytes(&[0x61, 0x7b, 0xa0, 0x37, 0x01])
        .write_u64(64_184_800)
        .write_b256(plan_block().hash)
        .write_u64(DEADLINE);
    w.write_len(2);
    // max spent (tag 0) of the token on Base (chain id, token tag 1, address), amount 100;
    // native argument (tag 1) of call 0 at "amount"
    w.write_u8(0)
        .write_u64(8453)
        .write_u8(1)
        .write_address(TOKEN)
        .write_u256(U256::from(100_u8))
        .write_u8(1)
        .write_u16(0)
        .write_str("amount");
    // deadline (tag 2); simulation only (tag 4), no deadline argument (reason 5)
    w.write_u8(2).write_u64(DEADLINE).write_u8(4).write_u8(5);
    w.write_len(0);
    assert_eq!(id, ExecutableId(w.finalize()), "the documented EOA layout");
    assert_eq!(
        id,
        ExecutableId(b256!(
            "8c8681498eb027c115590bcef5f947d7e817fdc4be3dcbd30f397cf7a788f387"
        )),
        "EOA executable id golden"
    );
}

/// A Safe batch executable.
fn safe_executable() -> SealedExecutable {
    let AccountStack::Safe(account) = safe() else {
        return sample_executable();
    };
    SealedExecutable {
        envelope: Envelope::Safe(Box::new(SafeExecutable {
            safe: account.safe().clone(),
            submitter: HOLDER,
            tx: SafeTx::Batch {
                multisend: address!("00000000000000000000000000000000000000d4"),
                data: Bytes::from_static(&[0x8d, 0x80, 0xff, 0x0a]),
            },
            safe_tx_hash: B256::repeat_byte(0x5a),
            inner: vec![MultiSendCall {
                to: POOL,
                value: U256::ZERO,
                data: Bytes::from_static(&[0x01]),
            }],
        })),
        ..sample_executable()
    }
}

/// A named edit of a Safe executable.
type SafeEdit = (&'static str, fn(&mut SafeExecutable));

#[test]
fn seal_safe_executable_id_commits_the_safe_transaction() {
    let base = safe_executable();
    let id = compute_executable_id(&base, &plan_block());
    assert_ne!(
        id,
        compute_executable_id(&sample_executable(), &plan_block()),
        "Safe and EOA ids are domain-separated"
    );
    let edits: [SafeEdit; 5] = [
        ("Safe nonce", |s| s.safe.nonce = U256::from(8_u8)),
        ("Safe tx hash", |s| s.safe_tx_hash = B256::repeat_byte(0x5b)),
        ("submitter", |s| s.submitter = STRANGER),
        ("inner calls", |s| s.inner.clear()),
        ("rejection", |s| s.tx = SafeTx::Rejection),
    ];
    for (name, edit) in edits {
        let mut executable = base.clone();
        if let Envelope::Safe(safe) = &mut executable.envelope {
            edit(safe);
        }
        assert_ne!(
            compute_executable_id(&executable, &plan_block()),
            id,
            "the Safe id commits the {name}"
        );
    }
    let mut gas = base;
    gas.gas_ceiling = 900_000;
    assert_eq!(
        compute_executable_id(&gas, &plan_block()),
        id,
        "no gas in the Safe id"
    );
}

fn sample_approval() -> PlanApproval {
    PlanApproval {
        intent_id: IntentId(B256::repeat_byte(0x01)),
        executables: vec![
            ApprovedExecutable {
                id: ExecutableId(B256::repeat_byte(0x02)),
                gas_ceiling: 80_000,
            },
            ApprovedExecutable {
                id: ExecutableId(B256::repeat_byte(0x03)),
                gas_ceiling: 250_000,
            },
        ],
        fee_ceilings: BTreeMap::from([(
            Chain::Base,
            FeeCeiling {
                max_fee_per_gas: 3_000_000_000,
                max_priority_fee_per_gas: 1_000_000,
            },
        )]),
        cancel_fee_ceilings: BTreeMap::from([(
            Chain::Base,
            FeeCeiling {
                max_fee_per_gas: 6_000_000_000,
                max_priority_fee_per_gas: 2_000_000,
            },
        )]),
        expires_at_unix: DEADLINE,
        digest: RunId(B256::ZERO),
    }
}

#[test]
fn seal_approval_digest_golden_including_cancel_fee_ceilings() {
    let approval = sample_approval();
    let digest = compute_approval_digest(&approval);
    let mut w = CanonicalWriter::new("hpm.dev/v2/approval");
    w.write_b256(B256::repeat_byte(0x01));
    w.write_len(2)
        .write_b256(B256::repeat_byte(0x02))
        .write_b256(B256::repeat_byte(0x03));
    w.write_len(1)
        .write_u64(8453)
        .write_u128(3_000_000_000)
        .write_u128(1_000_000);
    w.write_len(2).write_u64(80_000).write_u64(250_000);
    w.write_len(1)
        .write_u64(8453)
        .write_u128(6_000_000_000)
        .write_u128(2_000_000);
    w.write_u64(DEADLINE);
    assert_eq!(
        digest,
        RunId(w.finalize()),
        "intent id, executable ids, fee ceilings, gas ceilings, cancel fee ceilings, expiry"
    );
    assert_eq!(
        digest,
        RunId(b256!(
            "2eb935f24ab13973c943ba6b1eca31eaaff9eb3bce43bdac5899961d3ed46b40"
        )),
        "approval digest golden"
    );
    let stored = PlanApproval {
        digest: RunId(B256::repeat_byte(0xee)),
        ..approval.clone()
    };
    assert_eq!(
        compute_approval_digest(&stored),
        digest,
        "the stored digest is recomputed, never read"
    );

    let mut variants: Vec<(&str, PlanApproval)> = Vec::new();
    let mut edit = |name, f: fn(&mut PlanApproval)| {
        let mut changed = approval.clone();
        f(&mut changed);
        variants.push((name, changed));
    };
    edit("intent id", |a| {
        a.intent_id = IntentId(B256::repeat_byte(0x09));
    });
    edit("executable order", |a| a.executables.reverse());
    edit("gas ceiling", |a| {
        if let Some(first) = a.executables.first_mut() {
            first.gas_ceiling += 1;
        }
    });
    edit("fee ceiling", |a| {
        if let Some(ceiling) = a.fee_ceilings.get_mut(&Chain::Base) {
            ceiling.max_fee_per_gas += 1;
        }
    });
    edit("cancel fee ceiling", |a| {
        if let Some(ceiling) = a.cancel_fee_ceilings.get_mut(&Chain::Base) {
            ceiling.max_priority_fee_per_gas += 1;
        }
    });
    edit("cancel ceilings moved to fees", |a| {
        std::mem::swap(&mut a.fee_ceilings, &mut a.cancel_fee_ceilings);
    });
    edit("expiry", |a| a.expires_at_unix += 1);
    edit("another chain", |a| {
        a.cancel_fee_ceilings.insert(
            Chain::Optimism,
            FeeCeiling {
                max_fee_per_gas: 1,
                max_priority_fee_per_gas: 1,
            },
        );
    });
    for (name, changed) in &variants {
        assert_ne!(
            compute_approval_digest(changed),
            digest,
            "the digest commits the {name}"
        );
    }
}

#[test]
fn seal_approval_digest_orders_chains_by_numeric_id() {
    let ceiling = |fee| FeeCeiling {
        max_fee_per_gas: fee,
        max_priority_fee_per_gas: 1,
    };
    let approval = PlanApproval {
        fee_ceilings: BTreeMap::from([(Chain::Base, ceiling(2)), (Chain::Optimism, ceiling(3))]),
        ..sample_approval()
    };
    let swapped = PlanApproval {
        fee_ceilings: BTreeMap::from([(Chain::Base, ceiling(3)), (Chain::Optimism, ceiling(2))]),
        ..sample_approval()
    };
    assert_ne!(
        compute_approval_digest(&approval),
        compute_approval_digest(&swapped),
        "each ceiling stays bound to its chain"
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn seal_executable_id_is_stable_under_gas_and_changes_with_bytes(
        gas in any::<u64>(),
        data in proptest::collection::vec(any::<u8>(), 0..64),
        flip in any::<usize>(),
    ) {
        let mut executable = sample_executable();
        if let Some(tx) = eoa_tx(&mut executable) {
            tx.data = Bytes::from(data.clone());
        }
        let id = compute_executable_id(&executable, &plan_block());
        executable.gas_ceiling = gas;
        proptest::prop_assert_eq!(compute_executable_id(&executable, &plan_block()), id);
        if !data.is_empty() {
            let mut mutated = data;
            let at = flip % mutated.len();
            if let Some(byte) = mutated.get_mut(at) {
                *byte ^= 0x01;
            }
            if let Some(tx) = eoa_tx(&mut executable) {
                tx.data = Bytes::from(mutated);
            }
            proptest::prop_assert_ne!(compute_executable_id(&executable, &plan_block()), id);
        }
    }
}

// ---------------------------------------------------------------- 23.2 EOA executables

/// A round over the EOA holder, owning everything a request borrows.
struct Round {
    stack: AccountStack,
    block: BlockRef,
    calls: Vec<BoundCall>,
    call_shapes: BTreeMap<u16, AbiShape>,
    swaps: Vec<SwapBatchSpec>,
    classes: YieldClassMap,
    policy: LoweringPolicy,
    first_nonce: u64,
}

impl Round {
    fn new(calls: Vec<BoundCall>, classes: YieldClassMap) -> Self {
        let call_shapes = calls
            .iter()
            .filter_map(|call| shape_for_call(call).map(|shape| (call.index, shape)))
            .collect();
        Self {
            stack: eoa(),
            block: plan_block(),
            calls,
            call_shapes,
            swaps: Vec::new(),
            classes,
            policy: LoweringPolicy::default(),
            first_nonce: FIRST_NONCE,
        }
    }

    fn request(&self) -> RoundLoweringRequest<'_> {
        RoundLoweringRequest {
            stack: &self.stack,
            chain: Chain::Base,
            plan_block: &self.block,
            calls: &self.calls,
            call_shapes: &self.call_shapes,
            swap_batches: &self.swaps,
            order: &[],
            swap_context: None,
            atomic: None,
            deadline: DEADLINE,
            first_nonce: self.first_nonce,
            mandate_hash: B256::repeat_byte(0x3a),
            policy: &self.policy,
            classes: &self.classes,
            projected_native: U256::ZERO,
        }
    }

    fn lower(&self) -> Result<Vec<SealedExecutable>, RoundLoweringError> {
        match lower_round(&self.request())? {
            LoweredRound::Eoa(executables) => Ok(executables),
            LoweredRound::Safe(_) => Err(RoundLoweringError::UnsupportedLayering(
                Layering::SafeHolder,
            )),
        }
    }
}

/// The EOA transaction of an executable.
const fn eoa_of(executable: &SealedExecutable) -> Option<&EoaTx> {
    match &executable.envelope {
        Envelope::Eoa(tx) => Some(tx),
        Envelope::Safe(_) => None,
    }
}

#[test]
fn eoa_one_executable_per_call_with_consecutive_nonces() {
    let calls = vec![
        approve_call(0, TOKEN, POOL, 100, TokenStandard::Erc20),
        bound_call(
            1,
            POOL,
            depositCall {
                assets: U256::from(100_u8),
                receiver: HOLDER,
            }
            .abi_encode(),
            vec![max_spent(TOKEN, 100, arg("assets"))],
            observed(),
        ),
        BoundCall {
            verify: vec![ReadBackSpec {
                name: "poked".to_owned(),
                target: DISTRIBUTOR,
                calldata: Bytes::from_static(&[0x01]),
                expect: AbiValue::Bool(true),
                reason: "the poke is recorded".to_owned(),
            }],
            ..bound_call(
                2,
                DISTRIBUTOR,
                pokeCall {}.abi_encode(),
                Vec::new(),
                observed(),
            )
        },
    ];
    let round = Round::new(calls, YieldClassMap::default());
    let executables = round.lower().expect("lowered");
    assert_eq!(executables.len(), 3, "one executable per call");
    for (k, (executable, call)) in executables.iter().zip(&round.calls).enumerate() {
        let step = u16::try_from(k).expect("small");
        assert_eq!(
            eoa_of(executable),
            Some(&EoaTx {
                from: HOLDER,
                nonce: FIRST_NONCE + u64::from(step),
                to: call.target,
                value: call.value,
                data: call.calldata.clone(),
            }),
            "step {k} sends call {k}'s exact bytes at nonce first + {k}"
        );
        assert_eq!(executable.step, step, "step index");
        assert_eq!(executable.chain, Chain::Base, "chain");
        assert_eq!(executable.deadline, DEADLINE, "deadline");
        assert_eq!(
            executable.gas_ceiling, 0,
            "the runtime sets gas from simulation"
        );
        assert!(
            executable.code_pins.is_empty(),
            "code identity lives in the bounds"
        );
        assert_eq!(
            executable.intents,
            vec![call.intent],
            "the intent it serves"
        );
        assert_eq!(executable.verify, call.verify, "read-backs carried");
        assert_eq!(
            executable.id,
            compute_executable_id(executable, &round.block),
            "the id is the seal of what it carries"
        );
    }
    let ids: BTreeSet<ExecutableId> = executables.iter().map(|e| e.id).collect();
    assert_eq!(ids.len(), 3, "distinct ids");
}

#[test]
fn eoa_spending_an_unenforced_credit_of_the_round_is_e7101() {
    let claim = bound_call(
        0,
        DISTRIBUTOR,
        claimCall { recipient: HOLDER }.abi_encode(),
        vec![recipient(HOLDER, arg("recipient"))],
        observed(),
    );
    let spend = bound_call(
        1,
        ROUTER,
        swap_calldata(100, 95, HOLDER, DEADLINE),
        vec![
            max_spent(REWARD, 100, arg("amountIn")),
            min_received(RECEIPT, 95, YieldClass::Market, arg("minOut")),
            declared(engine_deadline(), arg("deadline")),
        ],
        observed(),
    );
    let discovered = classes(&[(0, REWARD, YieldClass::Discovered, RateKind::Variable)]);
    let round = Round::new(vec![claim.clone(), spend.clone()], discovered);
    let refused = round.lower();
    assert_eq!(
        refused,
        Err(RoundLoweringError::UnenforcedCreditSpent {
            call: 1,
            producer: 0,
            asset: erc20(REWARD),
        }),
        "a discovered reward is spent in the next round"
    );
    assert_eq!(
        refused.map_err(|e| e.diag_code()).err(),
        Some(DiagCode::E7101),
        "E7101"
    );

    let declared_discovered = BoundCall {
        bounds: vec![
            recipient(HOLDER, arg("recipient")),
            min_received(REWARD, 0, YieldClass::Discovered, BoundSource::None),
        ],
        ..claim.clone()
    };
    let round = Round::new(
        vec![declared_discovered, spend.clone()],
        YieldClassMap::default(),
    );
    assert!(
        matches!(
            round.lower(),
            Err(RoundLoweringError::UnenforcedCreditSpent { .. })
        ),
        "a declared discovered minimum is an unenforced credit too"
    );

    let other_asset = BoundCall {
        bounds: vec![
            max_spent(TOKEN, 100, arg("amountIn")),
            min_received(RECEIPT, 95, YieldClass::Market, arg("minOut")),
            declared(engine_deadline(), arg("deadline")),
        ],
        ..spend.clone()
    };
    let discovered = classes(&[(0, REWARD, YieldClass::Discovered, RateKind::Variable)]);
    Round::new(vec![claim.clone(), other_asset], discovered)
        .lower()
        .expect("spending another asset is fine");

    let reversed = vec![
        BoundCall { index: 0, ..spend },
        BoundCall { index: 1, ..claim },
    ];
    let discovered_later = classes(&[(1, REWARD, YieldClass::Discovered, RateKind::Variable)]);
    Round::new(reversed, discovered_later)
        .lower()
        .expect("a credit produced after the spend is not spent by it");
}

#[test]
fn eoa_an_undeclared_spend_of_an_unenforced_credit_is_e7101() {
    let claim = bound_call(
        0,
        DISTRIBUTOR,
        claimCall { recipient: HOLDER }.abi_encode(),
        vec![recipient(HOLDER, arg("recipient"))],
        observed(),
    );
    let discovered = classes(&[(0, REWARD, YieldClass::Discovered, RateKind::Variable)]);
    let transfer = bound_call(
        1,
        REWARD,
        transferCall {
            to: STRANGER,
            amount: U256::from(777_u16),
        }
        .abi_encode(),
        Vec::new(),
        observed(),
    );
    for (case, spend) in [
        ("a transfer of the reward", transfer),
        (
            "an approval of the reward",
            approve_call(1, REWARD, ROUTER, 777, TokenStandard::Erc20),
        ),
    ] {
        assert_eq!(
            Round::new(vec![claim.clone(), spend], discovered.clone()).lower(),
            Err(RoundLoweringError::UnenforcedCreditSpent {
                call: 1,
                producer: 0,
                asset: erc20(REWARD),
            }),
            "{case} declares no max spent and still spends the credit"
        );
    }
}

#[test]
fn eoa_native_value_after_a_discovered_native_yield_is_e7101() {
    let claim = bound_call(
        0,
        DISTRIBUTOR,
        claimCall { recipient: HOLDER }.abi_encode(),
        vec![declared(
            BoundKind::MinReceived {
                asset: AssetId::native(Chain::Base),
                amount: U256::ZERO,
                class: YieldClass::Discovered,
            },
            BoundSource::None,
        )],
        observed(),
    );
    let pay = BoundCall {
        value: U256::from(1_u8),
        ..bound_call(
            1,
            DISTRIBUTOR,
            pokeCall {}.abi_encode(),
            Vec::new(),
            observed(),
        )
    };
    assert!(
        matches!(
            Round::new(vec![claim, pay], YieldClassMap::default()).lower(),
            Err(RoundLoweringError::UnenforcedCreditSpent { call: 1, .. })
        ),
        "sending value spends the native credit; the round rule runs before assignment, which \
         would refuse the value itself (E7100)"
    );
}

#[test]
fn eoa_erc721_approve_is_never_an_amount() {
    let nft = ApprovalSpec {
        token: COLLECTION,
        spender: VAULT,
        standard: TokenStandard::Erc721,
        amount: U256::from(77_u8),
    };
    assert_eq!(
        approval_allowance(&nft),
        None,
        "a token id is not an allowance"
    );
    assert_eq!(
        approval_allowance(&ApprovalSpec {
            standard: TokenStandard::Erc20,
            ..nft
        }),
        Some(U256::from(77_u8)),
        "an ERC-20 approval is its amount"
    );

    let consume = bound_call(
        1,
        VAULT,
        mintCall {
            shares: U256::from(77_u8),
            receiver: HOLDER,
        }
        .abi_encode(),
        vec![max_spent(
            COLLECTION,
            77,
            BoundSource::Allowance { approval_call: 0 },
        )],
        observed(),
    );
    let round = Round::new(
        vec![
            approve_call(0, COLLECTION, VAULT, 77, TokenStandard::Erc721),
            consume,
        ],
        YieldClassMap::default(),
    );
    let refused = round.lower().map(|_| Vec::new());
    assert_eq!(
        unenforceable(&refused),
        Some(Unenforceable::ApprovalMissing),
        "an NFT approval of id 77 never caps a pull of 77 tokens"
    );
}

#[test]
fn eoa_cancel_is_a_zero_value_self_send_at_the_nonce() {
    assert_eq!(
        build_cancel(HOLDER, 44),
        EoaTx {
            from: HOLDER,
            nonce: 44,
            to: HOLDER,
            value: U256::ZERO,
            data: Bytes::new(),
        },
        "DD-42 cancel"
    );
}

#[test]
fn round_rejects_missing_safe_authorization_and_unordered_swaps() {
    let call = bound_call(
        0,
        DISTRIBUTOR,
        pokeCall {}.abi_encode(),
        Vec::new(),
        observed(),
    );
    let mut round = Round::new(vec![call], YieldClassMap::default());
    round.stack = safe();
    let refused = lower_round(&round.request());
    assert_eq!(
        refused,
        Err(RoundLoweringError::UnsupportedLayering(
            Layering::SafeHolder
        )),
        "Safe requires verified batch authorization"
    );
    assert_eq!(
        refused.map_err(|e| e.diag_code()).err(),
        Some(DiagCode::E1208),
        "E1208"
    );

    round.stack = eoa();
    round.swaps = vec![SwapBatchSpec {
        venue: VenueSpec {
            name: "venue".to_owned(),
            chain: Chain::Base,
            pool_kinds: Vec::new(),
            kind: VenueKind::PerLeg(PerLegSpec {
                target: ROUTER,
                selector: [0; 4],
                input: "(uint256)".to_owned(),
                fields: Vec::new(),
                deadline_wrapper: None,
            }),
            eligibility: None,
            twap: None,
            fee_cap: None,
        },
        holder: HOLDER,
        legs: Vec::new(),
        checks: Vec::new(),
        deadline: DEADLINE,
    }];
    let refused = lower_round(&round.request());
    assert_eq!(
        refused,
        Err(RoundLoweringError::InvalidUnitOrder),
        "mixed units require explicit binder order"
    );
    assert_eq!(
        refused.map_err(|e| e.diag_code()).err(),
        Some(DiagCode::E8103),
        "E8103"
    );
}

#[test]
fn eoa_plain_calldata_lowers_without_a_guard() {
    let call = bound_call(
        0,
        DISTRIBUTOR,
        vec![0xde, 0xad, 0xbe, 0xef],
        Vec::new(),
        observed(),
    );
    let executables = Round::new(vec![call], YieldClassMap::default())
        .lower()
        .expect("no blanket refusal of plain calldata on the EOA path");
    let bounds = executables.first().map_or_default(|e| e.bounds.clone());
    assert_eq!(
        bounds,
        vec![
            StepBound {
                bound: engine_deadline(),
                mode: sim_only(SimOnlyReason::NoDeadlineArg),
            },
            StepBound {
                bound: identity(DISTRIBUTOR, observed()),
                mode: sim_only(SimOnlyReason::CodeIdentityOnEoa),
            },
        ],
        "only the engine's own bounds"
    );
}

#[test]
fn eoa_input_shape_is_checked() {
    let poke = |index| {
        bound_call(
            index,
            DISTRIBUTOR,
            pokeCall {}.abi_encode(),
            Vec::new(),
            observed(),
        )
    };
    let lower = |calls| Round::new(calls, YieldClassMap::default()).lower();

    let out_of_order = lower(vec![poke(1)]);
    assert_eq!(
        out_of_order,
        Err(RoundLoweringError::OutOfOrder {
            position: 0,
            index: 1
        }),
        "call k sits at position k"
    );
    assert_eq!(
        out_of_order.map_err(|e| e.diag_code()).err(),
        Some(DiagCode::E8103),
        "E8103"
    );

    let elsewhere = lower(vec![BoundCall {
        chain: Chain::Optimism,
        ..poke(0)
    }]);
    assert_eq!(
        elsewhere,
        Err(RoundLoweringError::WrongChain {
            subject: ChainSubject::Call(0),
            expected: Chain::Base,
            found: Chain::Optimism,
        }),
        "a call on another chain"
    );
    assert_eq!(
        elsewhere.map_err(|e| e.diag_code()).err(),
        Some(DiagCode::E2109),
        "E2109"
    );

    let foreign_bound = lower(vec![BoundCall {
        bounds: vec![declared(
            BoundKind::MaxSpent {
                asset: AssetId::erc20(Chain::Optimism, TOKEN),
                amount: U256::from(100_u8),
            },
            BoundSource::Allowance { approval_call: 0 },
        )],
        ..poke(0)
    }]);
    assert_eq!(
        foreign_bound,
        Err(RoundLoweringError::WrongChain {
            subject: ChainSubject::Bound(0),
            expected: Chain::Base,
            found: Chain::Optimism,
        }),
        "a bound on an asset of another chain"
    );

    let mut round = Round::new(vec![poke(0)], YieldClassMap::default());
    round.block.chain = Chain::Optimism;
    assert_eq!(
        round.lower(),
        Err(RoundLoweringError::WrongChain {
            subject: ChainSubject::PlanBlock,
            expected: Chain::Base,
            found: Chain::Optimism,
        }),
        "a plan block of another chain"
    );

    let mut round = Round::new(vec![poke(0), poke(1)], YieldClassMap::default());
    round.first_nonce = u64::MAX;
    let refused = round.lower();
    assert_eq!(
        refused,
        Err(RoundLoweringError::NonceOverflow {
            first_nonce: u64::MAX,
            step: 1
        }),
        "the second step's nonce overflows"
    );
    assert_eq!(
        refused.map_err(|e| e.diag_code()).err(),
        Some(DiagCode::E8020),
        "E8020"
    );
}

#[test]
fn eoa_approval_calldata_must_be_its_spec() {
    let approve = approve_call(0, TOKEN, POOL, 100, TokenStandard::Erc20);
    let mismatches = [
        (
            "an amount the calldata does not carry",
            BoundCall {
                approval: approve.approval.map(|spec| ApprovalSpec {
                    amount: U256::from(101_u8),
                    ..spec
                }),
                ..approve.clone()
            },
        ),
        (
            "another spender",
            BoundCall {
                approval: approve.approval.map(|spec| ApprovalSpec {
                    spender: ROUTER,
                    ..spec
                }),
                ..approve.clone()
            },
        ),
        (
            "another token",
            BoundCall {
                target: RECEIPT,
                pins: vec![(RECEIPT, observed())],
                ..approve.clone()
            },
        ),
        (
            "value on an approve",
            BoundCall {
                value: U256::from(1_u8),
                ..approve.clone()
            },
        ),
        (
            "an approve without its spec",
            BoundCall {
                approval: None,
                ..approve
            },
        ),
    ];
    for (case, call) in mismatches {
        let refused = Round::new(vec![call], YieldClassMap::default()).lower();
        assert_eq!(
            refused,
            Err(RoundLoweringError::ApprovalMismatch { call: 0 }),
            "{case}"
        );
        assert_eq!(
            refused.map_err(|e| e.diag_code()).err(),
            Some(DiagCode::E3004),
            "{case}: E3004"
        );
    }
}

// ---------------------------------------------------------------- 23.4 §6.2 rows

/// aToken-like receipt of a supply, 1:1 with the asset up to rounding.
const A_TOKEN: Address = RECEIPT;

fn aave_supply_call(index: u16, amount: u64) -> BoundCall {
    bound_call(
        index,
        POOL,
        supplyCall {
            asset: TOKEN,
            amount: U256::from(amount),
            onBehalfOf: HOLDER,
            referralCode: 0,
        }
        .abi_encode(),
        vec![
            max_spent(TOKEN, amount, arg("amount")),
            min_received(
                A_TOKEN,
                amount - 2,
                YieldClass::ProtocolRate,
                BoundSource::None,
            ),
            recipient(HOLDER, arg("onBehalfOf")),
        ],
        manifest("aave_v3_pool"),
    )
}

fn aave_withdraw_call(index: u16, amount: U256, spent: u64, received: u64) -> BoundCall {
    bound_call(
        index,
        POOL,
        withdrawCall {
            asset: TOKEN,
            amount,
            to: HOLDER,
        }
        .abi_encode(),
        vec![
            max_spent(A_TOKEN, spent, BoundSource::None),
            min_received(TOKEN, received, YieldClass::ProtocolRate, BoundSource::None),
            recipient(HOLDER, arg("to")),
        ],
        manifest("aave_v3_pool"),
    )
}

fn aave_classes(call: u16) -> YieldClassMap {
    classes(&[
        (call, A_TOKEN, YieldClass::ProtocolRate, RateKind::Fixed),
        (call, TOKEN, YieldClass::ProtocolRate, RateKind::Fixed),
    ])
}

fn modes(executable: &SealedExecutable) -> Vec<(BoundKind, EnforcementMode)> {
    executable
        .bounds
        .iter()
        .map(|b| (b.bound.clone(), b.mode.clone()))
        .collect()
}

#[test]
fn row_aave_v3_supply_create_and_increase() {
    let d = 1_000;
    let round = Round::new(
        vec![
            approve_call(0, TOKEN, POOL, d, TokenStandard::Erc20),
            aave_supply_call(1, d),
        ],
        aave_classes(1),
    );
    let executables = round.lower().expect("supply lowers on an EOA");
    let [approve, supply] = <[SealedExecutable; 2]>::try_from(executables).expect("two steps");
    assert_eq!(
        modes(&approve),
        vec![
            (engine_deadline(), sim_only(SimOnlyReason::NoDeadlineArg)),
            (
                identity(TOKEN, observed()),
                sim_only(SimOnlyReason::CodeIdentityOnEoa)
            ),
        ],
        "approve: EOA sim-gate deadline, gate-checked token code"
    );
    assert_eq!(
        modes(&supply),
        vec![
            (
                BoundKind::MaxSpent {
                    asset: erc20(TOKEN),
                    amount: U256::from(d),
                },
                native_arg(1, "amount"),
            ),
            (
                BoundKind::MinReceived {
                    asset: erc20(A_TOKEN),
                    amount: U256::from(d - 2),
                    class: YieldClass::ProtocolRate,
                },
                sim_only(SimOnlyReason::ProtocolRateOnEoa),
            ),
            (
                BoundKind::Recipient { address: HOLDER },
                native_arg(1, "onBehalfOf")
            ),
            (engine_deadline(), sim_only(SimOnlyReason::NoDeadlineArg)),
            (
                identity(POOL, manifest("aave_v3_pool")),
                sim_only(SimOnlyReason::CodeIdentityOnEoa),
            ),
        ],
        "supply: Arg amount + exact approval, aToken d − 2 sim-gated (fixed rate), Arg onBehalfOf"
    );
}

#[test]
fn row_aave_v3_supply_decrease_and_destroy() {
    let d = 1_000;
    let decrease = Round::new(
        vec![aave_withdraw_call(0, U256::from(d), d + 2, d)],
        aave_classes(0),
    )
    .lower()
    .expect("decrease lowers on an EOA");
    let destroy = Round::new(
        vec![aave_withdraw_call(0, U256::MAX, 5_002, 5_000)],
        aave_classes(0),
    )
    .lower()
    .expect("destroy lowers on an EOA");
    for (row, executables, spent, received) in [
        ("decrease", decrease, d + 2, d),
        ("destroy", destroy, 5_002, 5_000),
    ] {
        let withdraw = executables.first().expect("one step");
        assert_eq!(
            modes(withdraw),
            vec![
                (
                    BoundKind::MaxSpent {
                        asset: erc20(A_TOKEN),
                        amount: U256::from(spent),
                    },
                    sim_only(SimOnlyReason::ProtocolRateOnEoa),
                ),
                (
                    BoundKind::MinReceived {
                        asset: erc20(TOKEN),
                        amount: U256::from(received),
                        class: YieldClass::ProtocolRate,
                    },
                    sim_only(SimOnlyReason::ProtocolRateOnEoa),
                ),
                (
                    BoundKind::Recipient { address: HOLDER },
                    native_arg(0, "to")
                ),
                (engine_deadline(), sim_only(SimOnlyReason::NoDeadlineArg)),
                (
                    identity(POOL, manifest("aave_v3_pool")),
                    sim_only(SimOnlyReason::CodeIdentityOnEoa),
                ),
            ],
            "{row}: aToken spent and asset received at the fixed rate, Arg to"
        );
    }
}

#[test]
fn eoa_approvals_do_not_exceed_their_consumers() {
    let d = 1_000;
    let unlimited = Round::new(
        vec![
            approve_call(0, TOKEN, POOL, u64::MAX, TokenStandard::Erc20),
            aave_supply_call(1, d),
        ],
        aave_classes(1),
    );
    let refused = unlimited.lower();
    assert_eq!(
        refused,
        Err(RoundLoweringError::UnenforceableBound {
            call: 0,
            bound: Box::new(BoundKind::MaxSpent {
                asset: erc20(TOKEN),
                amount: U256::from(d),
            }),
            reason: Unenforceable::ApprovalExceedsBound,
        }),
        "an approval above the supply's amount stays live during the step (DD-43)"
    );
    assert_eq!(
        refused.map_err(|e| e.diag_code()).err(),
        Some(DiagCode::E7100),
        "E7100"
    );
    let unconsumed = Round::new(
        vec![approve_call(0, TOKEN, POOL, 100, TokenStandard::Erc20)],
        YieldClassMap::default(),
    );
    assert_eq!(
        unenforceable(&unconsumed.lower().map(|_| Vec::new())),
        Some(Unenforceable::ApprovalExceedsBound),
        "an approval no call of the round consumes"
    );
    Round::new(
        vec![
            approve_call(0, TOKEN, POOL, 0, TokenStandard::Erc20),
            approve_call(1, TOKEN, POOL, d, TokenStandard::Erc20),
            aave_supply_call(2, d),
        ],
        aave_classes(2),
    )
    .lower()
    .expect("a zero-reset token: zero first, then the exact need");
}

/// An edit of the round's lowering policy.
type PolicyEdit = fn(&mut LoweringPolicy);

#[test]
fn eoa_policy_allowlists_are_enforced() {
    let d = 1_000;
    let round_with = |edit: PolicyEdit| {
        let mut round = Round::new(
            vec![
                approve_call(0, TOKEN, POOL, d, TokenStandard::Erc20),
                aave_supply_call(1, d),
            ],
            aave_classes(1),
        );
        round.policy.allowed_selectors = Some(BTreeSet::from([
            approveCall::SELECTOR,
            supplyCall::SELECTOR,
        ]));
        round.policy.allowed_spenders = Some(BTreeSet::from([POOL]));
        round.policy.allowed_recipients = Some(BTreeSet::from([HOLDER]));
        edit(&mut round.policy);
        round
    };
    round_with(|_| ())
        .lower()
        .expect("every call inside every allowlist");
    let cases: [(&str, PolicyEdit, u16, PolicyRule); 3] = [
        (
            "a selector outside allowed_selectors",
            |policy| policy.allowed_selectors = Some(BTreeSet::from([approveCall::SELECTOR])),
            1,
            PolicyRule::Selector,
        ),
        (
            "an approval spender outside allowed_spenders",
            |policy| policy.allowed_spenders = Some(BTreeSet::from([VAULT])),
            0,
            PolicyRule::Spender,
        ),
        (
            "a recipient outside allowed_recipients",
            |policy| policy.allowed_recipients = Some(BTreeSet::from([STRANGER])),
            1,
            PolicyRule::Recipient,
        ),
    ];
    for (case, edit, call, rule) in cases {
        let refused = round_with(edit).lower();
        assert_eq!(
            refused,
            Err(RoundLoweringError::PolicyRefused { call, rule }),
            "{case}"
        );
        assert_eq!(
            refused.map_err(|e| e.diag_code()).err(),
            Some(DiagCode::E5005),
            "{case}: E5005"
        );
    }
}

fn vault_mint_call(index: u16, shares: u64, max_in: u64) -> BoundCall {
    bound_call(
        index,
        VAULT,
        mintCall {
            shares: U256::from(shares),
            receiver: HOLDER,
        }
        .abi_encode(),
        vec![
            max_spent(TOKEN, max_in, BoundSource::Allowance { approval_call: 0 }),
            min_received(RECEIPT, shares, YieldClass::ProtocolRate, arg("shares")),
            recipient(HOLDER, arg("receiver")),
        ],
        observed(),
    )
}

#[test]
fn row_erc4626_vault_position_increase_by_mint() {
    let (shares, max_in) = (990, 1_010);
    let round = Round::new(
        vec![
            approve_call(0, TOKEN, VAULT, max_in, TokenStandard::Erc20),
            vault_mint_call(1, shares, max_in),
        ],
        classes(&[(1, RECEIPT, YieldClass::ProtocolRate, RateKind::Variable)]),
    );
    let executables = round.lower().expect("mint lowers on an EOA");
    let mint = executables.get(1).expect("the mint step");
    assert_eq!(
        modes(mint),
        vec![
            (
                BoundKind::MaxSpent {
                    asset: erc20(TOKEN),
                    amount: U256::from(max_in),
                },
                EnforcementMode::Allowance { approval_call: 0 },
            ),
            (
                BoundKind::MinReceived {
                    asset: erc20(RECEIPT),
                    amount: U256::from(shares),
                    class: YieldClass::ProtocolRate,
                },
                native_arg(1, "shares"),
            ),
            (
                BoundKind::Recipient { address: HOLDER },
                native_arg(1, "receiver")
            ),
            (engine_deadline(), sim_only(SimOnlyReason::NoDeadlineArg)),
            (
                identity(VAULT, observed()),
                sim_only(SimOnlyReason::CodeIdentityOnEoa)
            ),
        ],
        "mint: the exact approval caps the pull, shares exact by Arg, Arg receiver"
    );

    let loose = Round::new(
        vec![
            approve_call(0, TOKEN, VAULT, max_in + 1, TokenStandard::Erc20),
            vault_mint_call(1, shares, max_in),
        ],
        YieldClassMap::default(),
    );
    assert_eq!(
        unenforceable(&loose.lower().map(|_| Vec::new())),
        Some(Unenforceable::ApprovalExceedsBound),
        "an approval above max_in would let mint pull more"
    );
}

#[test]
fn row_erc4626_vault_position_exits_are_refused_on_an_eoa() {
    let variable = |call| {
        classes(&[
            (call, RECEIPT, YieldClass::ProtocolRate, RateKind::Variable),
            (call, TOKEN, YieldClass::ProtocolRate, RateKind::Variable),
        ])
    };
    let decrease = bound_call(
        0,
        VAULT,
        vault_exit::withdrawCall {
            assets: U256::from(500_u16),
            receiver: HOLDER,
            owner: HOLDER,
        }
        .abi_encode(),
        vec![
            max_spent(RECEIPT, 495, BoundSource::None),
            min_received(TOKEN, 500, YieldClass::ProtocolRate, arg("assets")),
            recipient(HOLDER, arg("receiver")),
        ],
        observed(),
    );
    let destroy = bound_call(
        0,
        VAULT,
        redeemCall {
            shares: U256::from(990_u16),
            receiver: HOLDER,
            owner: HOLDER,
        }
        .abi_encode(),
        vec![
            max_spent(RECEIPT, 990, arg("shares")),
            min_received(TOKEN, 1_000, YieldClass::ProtocolRate, BoundSource::None),
            recipient(HOLDER, arg("receiver")),
        ],
        observed(),
    );
    for (row, call) in [("decrease", decrease), ("destroy", destroy)] {
        let refused = Round::new(vec![call], variable(0)).lower();
        assert_eq!(
            refused
                .as_ref()
                .map_err(RoundLoweringError::diag_code)
                .err(),
            Some(DiagCode::E7100),
            "{row} is E7100 on an EOA"
        );
        assert_eq!(
            unenforceable(&refused.map(|_| Vec::new())),
            Some(Unenforceable::RateNotFixed),
            "{row}: ERC-4626 offers no native share cap on exit"
        );
    }
}

#[test]
fn row_variable_rate_deposit_is_refused_on_an_eoa() {
    let deposit = bound_call(
        1,
        VAULT,
        depositCall {
            assets: U256::from(1_000_u16),
            receiver: HOLDER,
        }
        .abi_encode(),
        vec![
            max_spent(TOKEN, 1_000, arg("assets")),
            min_received(RECEIPT, 990, YieldClass::ProtocolRate, BoundSource::None),
            recipient(HOLDER, arg("receiver")),
        ],
        observed(),
    );
    let round = Round::new(
        vec![
            approve_call(0, TOKEN, VAULT, 1_000, TokenStandard::Erc20),
            deposit,
        ],
        classes(&[(1, RECEIPT, YieldClass::ProtocolRate, RateKind::Variable)]),
    );
    assert_eq!(
        unenforceable(&round.lower().map(|_| Vec::new())),
        Some(Unenforceable::RateNotFixed),
        "a variable-rate deposit is the donation attack DD-42 refuses"
    );
}

#[test]
fn enforcement_closes_inv_ds_06_wrong_slot_and_missing_shape_bypasses() {
    // Bypass attempt 1: minOut = 0 in calldata, while amountIn = 95 happens to match declared minOut=95!
    let spoofed_min_out = bound_call(
        0,
        ROUTER,
        swap_calldata(95, 0, HOLDER, DEADLINE),
        vec![
            min_received(RECEIPT, 95, YieldClass::Market, arg("minOut")),
            declared(engine_deadline(), arg("deadline")),
        ],
        observed(),
    );
    assert_eq!(
        unenforceable(&assign(&spoofed_min_out, &YieldClassMap::default())),
        Some(Unenforceable::NotInCalldata),
        "minOut=0 must be refused even when amountIn equals the declared min_received"
    );

    // Bypass attempt 2: deadline = U256::MAX in calldata, while amountIn = DEADLINE!
    let spoofed_deadline = bound_call(
        0,
        ROUTER,
        swapCall {
            amountIn: U256::from(DEADLINE),
            minOut: U256::from(95_u8),
            recipient: HOLDER,
            deadline: U256::MAX,
        }
        .abi_encode(),
        vec![
            min_received(RECEIPT, 95, YieldClass::Market, arg("minOut")),
            declared(engine_deadline(), arg("deadline")),
        ],
        observed(),
    );
    assert_eq!(
        unenforceable(&assign(&spoofed_deadline, &YieldClassMap::default())),
        Some(Unenforceable::NotInCalldata),
        "deadline=MAX must be refused even when amountIn equals DEADLINE"
    );

    // Missing ABI shape fails closed when any BoundSource::Arg is declared.
    let valid_swap = bound_call(
        0,
        ROUTER,
        swap_calldata(100, 95, HOLDER, DEADLINE),
        vec![
            min_received(RECEIPT, 95, YieldClass::Market, arg("minOut")),
            declared(engine_deadline(), arg("deadline")),
        ],
        observed(),
    );
    assert_eq!(
        unenforceable(&assign_enforcement(
            &eoa(),
            &valid_swap,
            None,
            &YieldClassMap::default(),
            None,
            DEADLINE,
        )),
        Some(Unenforceable::NotInCalldata),
        "NativeArg without an AbiShape must fail closed"
    );
}

#[test]
fn consumed_under_rejects_duplicate_max_spent() {
    let dup_consumer = bound_call(
        1,
        POOL,
        depositCall {
            assets: U256::from(100_u8),
            receiver: HOLDER,
        }
        .abi_encode(),
        vec![
            max_spent(TOKEN, 100, arg("assets")),
            max_spent(TOKEN, 100, arg("assets")),
        ],
        observed(),
    );
    let dup_round = Round::new(
        vec![
            approve_call(0, TOKEN, POOL, 200, TokenStandard::Erc20),
            dup_consumer,
        ],
        YieldClassMap::default(),
    );
    assert_eq!(
        unenforceable(&dup_round.lower().map(|_| Vec::new())),
        Some(Unenforceable::DuplicateBound),
        "duplicate MaxSpent bounds on one consumer call must fail closed"
    );
}

#[test]
fn consumed_under_rejects_u256_overflow_and_unlimited_approvals() {
    // 1. Two consumer MaxSpent bounds whose sum overflows U256 must fail closed (checked_add),
    //    never saturating to U256::MAX.
    let half_plus = (U256::MAX >> 1) + U256::from(1_u8);
    let approve_big = BoundCall {
        approval: Some(ApprovalSpec {
            token: TOKEN,
            spender: POOL,
            standard: TokenStandard::Erc20,
            amount: half_plus,
        }),
        ..bound_call(
            0,
            TOKEN,
            approveCall {
                spender: POOL,
                amount: half_plus,
            }
            .abi_encode(),
            Vec::new(),
            observed(),
        )
    };
    let consumer_call = |index: u16| {
        bound_call(
            index,
            POOL,
            depositCall {
                assets: half_plus,
                receiver: HOLDER,
            }
            .abi_encode(),
            vec![declared(
                BoundKind::MaxSpent {
                    asset: erc20(TOKEN),
                    amount: half_plus,
                },
                arg("assets"),
            )],
            observed(),
        )
    };
    let overflow_round = Round::new(
        vec![approve_big, consumer_call(1), consumer_call(2)],
        YieldClassMap::default(),
    );
    assert_eq!(
        unenforceable(&overflow_round.lower().map(|_| Vec::new())),
        Some(Unenforceable::ApprovalExceedsBound),
        "summing consumer MaxSpent bounds must fail closed on U256 overflow"
    );

    // 3. U256::MAX unlimited ERC-20 approval is unconditionally rejected.
    let unlimited_approve = BoundCall {
        approval: Some(ApprovalSpec {
            token: TOKEN,
            spender: POOL,
            standard: TokenStandard::Erc20,
            amount: U256::MAX,
        }),
        ..bound_call(
            0,
            TOKEN,
            approveCall {
                spender: POOL,
                amount: U256::MAX,
            }
            .abi_encode(),
            Vec::new(),
            observed(),
        )
    };
    let unlimited_round = Round::new(
        vec![unlimited_approve, consumer_call(1), consumer_call(2)],
        YieldClassMap::default(),
    );
    assert_eq!(
        unenforceable(&unlimited_round.lower().map(|_| Vec::new())),
        Some(Unenforceable::Vacuous),
        "U256::MAX unlimited approval must be unconditionally refused"
    );
}

mod routed_round {
    use super::*;
    use hpm_execution_ir::model::{
        CommandBatchSpec, CommandField, CommandLayout, LegKind, PoolKindSlug, SwapLegSpec,
    };
    use hpm_lowering::swap_batch::selector_of;
    use hpm_lowering::{AtomicRoundContext, RoundSwapContext, RoundUnit, assertDeadlineCall};

    const GUARD: Address = Address::repeat_byte(0x9a);
    const MULTISEND: Address = Address::repeat_byte(0x9b);

    sol! {
        function execute(bytes commands, bytes[] inputs, uint256 deadline);
        function aggregate3((address,bool,bytes)[] calls);
    }

    #[expect(
        clippy::expect_used,
        reason = "the fixture uses a valid pool-kind literal"
    )]
    fn swap_batch(holder: Address) -> SwapBatchSpec {
        let pool_kind = PoolKindSlug::new("aero_cl").expect("valid test slug");
        SwapBatchSpec {
            venue: VenueSpec {
                name: "metarouter".to_owned(),
                chain: Chain::Base,
                pool_kinds: vec![pool_kind.clone()],
                kind: VenueKind::CommandBatch(CommandBatchSpec {
                    target: ROUTER,
                    selector: executeCall::SELECTOR,
                    forbidden_flags: 0x80,
                    exact_in: BTreeMap::from([(
                        pool_kind.clone(),
                        CommandLayout {
                            id: 0,
                            input: "(address[],address,(uint8,uint256),bool,uint256,address)"
                                .to_owned(),
                            fields: vec![
                                CommandField::Pools,
                                CommandField::TokenIn,
                                CommandField::AmountSpend,
                                CommandField::PayerIsUser,
                                CommandField::MinOut,
                                CommandField::Recipient,
                            ],
                        },
                    )]),
                    balance_check: CommandLayout {
                        id: 14,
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
            },
            holder,
            legs: vec![SwapLegSpec {
                kind: LegKind::Pool {
                    pool_kind,
                    pools: vec![POOL],
                },
                token_in: erc20(TOKEN),
                token_out: erc20(RECEIPT),
                amount_in: U256::from(30u64),
                min_out: U256::from(29u64),
            }],
            checks: vec![BalanceCheckSpec {
                asset: erc20(RECEIPT),
                owner: holder,
                min_balance: U256::from(35u64),
            }],
            deadline: DEADLINE,
        }
    }

    const fn pin(address: Address, selectors: Vec<[u8; 4]>) -> SealedCodePin {
        SealedCodePin {
            address,
            expected_runtime_codehash: B256::repeat_byte(0x57),
            invoked_selectors: selectors,
            proxy: SealedProxyExpectation::None,
        }
    }

    fn ext_pins() -> BTreeMap<Address, CodeIdentity> {
        BTreeMap::from([(ROUTER, manifest("aero_metarouter_base"))])
    }

    const fn context<'a>(
        pins: &'a BTreeMap<Address, CodeIdentity>,
        pre: &'a BTreeMap<(u16, AssetId), U256>,
        intents: &'a BTreeMap<u16, Vec<IntentIndex>>,
    ) -> RoundSwapContext<'a> {
        RoundSwapContext {
            code_pins: pins,
            pre_balances: pre,
            intents,
        }
    }

    fn mixed_round(stack: AccountStack, following_bounds: Vec<DeclaredBound>) -> Round {
        let mut round = Round::new(
            vec![
                approve_call(0, TOKEN, ROUTER, 30, TokenStandard::Erc20),
                bound_call(
                    1,
                    DISTRIBUTOR,
                    pokeCall {}.abi_encode(),
                    following_bounds,
                    observed(),
                ),
            ],
            YieldClassMap::default(),
        );
        round.swaps.push(swap_batch(stack.holder()));
        round.stack = stack;
        round
    }

    const ORDER: [RoundUnit; 3] = [
        RoundUnit::Call(0),
        RoundUnit::SwapBatch(0),
        RoundUnit::Call(1),
    ];

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test assertions verify the sealed outputs"
    )]
    fn mixed_eoa_round_follows_binder_order_and_rejects_bad_floor() -> Result<(), RoundLoweringError>
    {
        let round = mixed_round(eoa(), Vec::new());
        let pins = ext_pins();
        let pre = BTreeMap::from([((0, erc20(RECEIPT)), U256::from(6u64))]);
        let intents = BTreeMap::from([(0, vec![IntentIndex(100), IntentIndex(101)])]);
        let req = RoundLoweringRequest {
            order: &ORDER,
            swap_context: Some(context(&pins, &pre, &intents)),
            ..round.request()
        };
        let LoweredRound::Eoa(execs) = lower_round(&req)? else {
            return Err(RoundLoweringError::InvalidUnitOrder);
        };
        assert_eq!(
            execs
                .iter()
                .filter_map(eoa_of)
                .map(|tx| tx.to)
                .collect::<Vec<_>>(),
            [TOKEN, ROUTER, DISTRIBUTOR]
        );
        let swap = execs.get(1).ok_or(RoundLoweringError::InvalidUnitOrder)?;
        assert_eq!(swap.intents, [IntentIndex(100), IntentIndex(101)]);
        assert!(swap.bounds.iter().any(|bound| matches!(
            bound.mode,
            EnforcementMode::NativeCheck {
                call: 1,
                command: 1
            }
        )));
        let tx = eoa_of(swap).ok_or(RoundLoweringError::InvalidUnitOrder)?;
        let commands = executeCall::abi_decode_validate(&tx.data)
            .map_err(|_| RoundLoweringError::InvalidUnitOrder)?;
        assert_eq!(commands.commands.as_ref(), &[0, 14]);
        assert_eq!(commands.deadline, U256::from(DEADLINE));
        assert_eq!(tx.nonce, FIRST_NONCE.saturating_add(1));

        let higher = BTreeMap::from([((0, erc20(RECEIPT)), U256::from(7u64))]);
        let bad_req = RoundLoweringRequest {
            swap_context: Some(context(&pins, &higher, &intents)),
            ..req
        };
        assert!(matches!(
            lower_round(&bad_req),
            Err(RoundLoweringError::UnenforceableBound {
                reason: Unenforceable::FloorBelowBound,
                ..
            })
        ));
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test assertions verify the sealed outputs"
    )]
    fn mixed_safe_round_checks_non_native_bounds_between_ordered_calls()
    -> Result<(), RoundLoweringError> {
        let round = mixed_round(
            safe(),
            vec![min_received(
                REWARD,
                5,
                YieldClass::Market,
                BoundSource::None,
            )],
        );
        let pins = ext_pins();
        let pre = BTreeMap::from([((0, erc20(RECEIPT)), U256::from(6u64))]);
        let intents = BTreeMap::from([(0, vec![IntentIndex(100)])]);
        let guard = pin(
            GUARD,
            vec![
                assertDeadlineCall::SELECTOR,
                selector_of("snapshotBalances(address,address[])"),
                selector_of(
                    "assertSnapshotPostConditions((uint256,(address,bytes32)[],(address,bytes32,bytes4,address,bytes32,bytes32)[],(address,bytes4,bytes32)[],(address,address,uint256)[],(address,address,uint256)[],(address,address,uint256,uint256)[],(address,address,address)[],(address,address,uint256,uint256)[],(address,address,uint256,uint256)[],(address,address,uint256)[]))",
                ),
            ],
        );
        let multisend = pin(MULTISEND, vec![selector_of("multiSend(bytes)")]);
        let req = RoundLoweringRequest {
            order: &ORDER,
            swap_context: Some(context(&pins, &pre, &intents)),
            atomic: Some(AtomicRoundContext::Safe {
                multisend: &multisend,
                guard: &guard,
            }),
            ..round.request()
        };
        let LoweredRound::Safe(exec) = lower_round(&req)? else {
            return Err(RoundLoweringError::InvalidUnitOrder);
        };
        let Envelope::Safe(safe) = &exec.envelope else {
            return Err(RoundLoweringError::InvalidUnitOrder);
        };
        assert_eq!(
            safe.inner.iter().map(|c| c.to).collect::<Vec<_>>(),
            [TOKEN, ROUTER, GUARD, DISTRIBUTOR, GUARD, GUARD]
        );
        assert_ne!(safe.safe_tx_hash, B256::ZERO);
        assert!(exec.bounds.iter().any(|bound| matches!(
            bound.mode,
            EnforcementMode::BatchGuard {
                guard_call: 4,
                check: GuardCheckRef {
                    section: GuardSection::SnapshotBalanceDelta,
                    ..
                },
            }
        )));
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test assertions verify the sealed outputs"
    )]
    fn mixed_private_round_requires_the_observed_holder_context() -> Result<(), RoundLoweringError>
    {
        let delegate = STRANGER;
        let stack = AccountStack::Eoa(EoaAccount {
            address: HOLDER,
            code: EoaCode::Delegated7702(delegate),
        });
        let round = mixed_round(stack, Vec::new());
        let pins = ext_pins();
        let pre = BTreeMap::from([((0, erc20(RECEIPT)), U256::from(6u64))]);
        let intents = BTreeMap::from([(0, vec![IntentIndex(100)])]);
        let guard = pin(GUARD, vec![assertDeadlineCall::SELECTOR]);
        let mut designator = vec![0xef, 0x01, 0x00];
        designator.extend_from_slice(delegate.as_slice());
        let mut executor = pin(HOLDER, vec![aggregate3Call::SELECTOR]);
        executor.expected_runtime_codehash = alloy_primitives::keccak256(designator);
        executor.proxy = SealedProxyExpectation::Eip7702DelegatedEoa {
            expected_delegate_address: delegate,
            expected_delegate_codehash: B256::repeat_byte(0x11),
        };
        let req = RoundLoweringRequest {
            order: &ORDER,
            swap_context: Some(context(&pins, &pre, &intents)),
            atomic: Some(AtomicRoundContext::PrivateExecutor {
                executor: &executor,
                guard: &guard,
            }),
            ..round.request()
        };
        let LoweredRound::Eoa(steps) = lower_round(&req)? else {
            return Err(RoundLoweringError::InvalidUnitOrder);
        };
        assert_eq!(steps.len(), 1);
        let tx = steps
            .first()
            .and_then(eoa_of)
            .ok_or(RoundLoweringError::InvalidUnitOrder)?;
        assert_eq!((tx.from, tx.to), (HOLDER, HOLDER));
        let packed = aggregate3Call::abi_decode_validate(&tx.data)
            .map_err(|_| RoundLoweringError::InvalidUnitOrder)?;
        assert_eq!(
            packed.calls.iter().map(|entry| entry.0).collect::<Vec<_>>(),
            [TOKEN, ROUTER, DISTRIBUTOR, GUARD]
        );

        let invalid = RoundLoweringRequest {
            stack: &eoa(),
            ..req
        };
        assert!(matches!(
            lower_round(&invalid),
            Err(RoundLoweringError::UnsupportedLayering(
                Layering::UnauthorizedExecutor
            ))
        ));
        Ok(())
    }
}
