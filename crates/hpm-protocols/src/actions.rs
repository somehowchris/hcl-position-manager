//! Static enum-dispatch `ProtocolAdapter` methods (`SPEC-05 §3.2`):
//! - [`ProtocolAdapter::build_action`]: typed domain [`ActionExpansion`] with exact `alloy-sol-types`
//!   calldata, allowance pins, and recipient checks
//! - [`ProtocolAdapter::decompose_position`]: custody-root & `YieldComponentKind` separation
//!   (handling Aerodrome/Velodrome CL staked vs unstaked fee/AERO toggle, Pendle/Spectra maturity,
//!   Makina cooldown lockup, Beefy withdrawal fee, and Aave/Moonwell/Morpho health)
//! - [`ProtocolAdapter::discover_positions`]: generalized RPC-only [`DiscoveryProbeSpec`] wiring.

use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::SolCall;
use bytes::Bytes;
use hpm_domain::{
    AssetId, Chain, Health, ProtocolId, ReceiptStandard, ValuationOutcome, YieldComponentKind,
};
use hpm_registry::ContractRegistry;
use smallvec::{SmallVec, smallvec};

use crate::abi::{
    solidly_cl as solidly_cl_abi, solidly_v2 as solidly_v2_abi, tier2 as tier2_abi,
    uniswap_v2 as uni_v2_abi, uniswap_v3 as uni_v3_abi,
};
use crate::catalog::{ProtocolAdapter, ProtocolVerb, SyComposability};
use crate::discovery::{DiscoveryProbeSpec, build_chain_discovery_spec};
use crate::error::ProtocolError;
use crate::lending::{
    encode_aave_borrow, encode_aave_repay, encode_aave_v2_deposit, encode_aave_v3_supply,
    encode_aave_v4_borrow, encode_aave_v4_repay, encode_aave_v4_supply, encode_aave_v4_withdraw,
    encode_aave_withdraw, encode_moonwell_borrow, encode_moonwell_claim_reward,
    encode_moonwell_mint, encode_moonwell_redeem, encode_moonwell_repay_borrow,
    encode_morpho_borrow, encode_morpho_repay, encode_morpho_supply, encode_morpho_withdraw,
    lt_adjusted_health,
};
use crate::makina::{
    encode_makina_deposit, encode_makina_request_redeem, encode_makina_sm_lock,
    encode_makina_sm_start_cooldown,
};
use crate::vaults::{
    CooldownStatus, encode_beefy_clm_deposit, encode_beefy_clm_withdraw, encode_beefy_v7_deposit,
    encode_beefy_v7_withdraw, encode_erc4626_deposit, encode_erc4626_redeem, encode_weth_deposit,
    encode_weth_withdraw, encode_wsteth_unwrap, encode_wsteth_wrap, evaluate_beefy_v7_shares,
    lst_valuation_outcome,
};
use crate::yield_tokens::{
    MaturityPhase, encode_curve_exchange, encode_pendle_add_liquidity_dual,
    encode_pendle_claim_interest_and_rewards, encode_pendle_redeem_py_to_sy,
    encode_pendle_swap_sy_for_pt_simple, encode_spectra_claim_yield, encode_spectra_deposit_ibt,
    encode_spectra_redeem_for_ibt, maturity_phase,
};

/// Single abstract EVM call step inside an [`ActionExpansion`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionCallStep {
    /// Target contract address.
    pub target: Address,
    /// Native ETH `msg.value` in wei (`U256::ZERO` for non-payable calls).
    pub value_wei: U256,
    /// Exact ABI-encoded calldata matching `contracts/abis/`.
    pub calldata: Bytes,
    /// Static human-readable step description (`ADR-024`: zero heap allocation).
    pub label: &'static str,
}

/// ERC-20 allowance requirement emitted alongside an [`ActionExpansion`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllowanceRequirement {
    /// ERC-20 token contract requiring approval.
    pub token: Address,
    /// Exact spender contract receiving approval.
    pub spender: Address,
    /// Exact minimum required allowance amount.
    pub amount: U256,
}

/// Deterministic, zero-`dyn` expansion returned by [`ProtocolAdapter::build_action`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionExpansion {
    /// Owning protocol identifier.
    pub protocol: ProtocolId,
    /// Target chain.
    pub chain: Chain,
    /// Executed HCL verb.
    pub verb: ProtocolVerb,
    /// Ordered call steps to lower into `hpm-execution-ir`.
    pub steps: SmallVec<[ActionCallStep; 4]>,
    /// Exact ERC-20 approvals needed before executing `steps`.
    pub allowances: SmallVec<[AllowanceRequirement; 2]>,
    /// Receipt standard produced by this action.
    pub output_receipt_standard: ReceiptStandard,
    /// Downstream SY composability classification.
    pub sy_composability: SyComposability,
    /// Estimated execution gas units.
    pub estimated_gas: u64,
}

/// Solidly pool volatility kind (avoids bool parameters in [`ActionRequest`]).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-kind Solidly AMM curve selector"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SolidlyPoolFlavor {
    /// Volatile `x * y = k`.
    Volatile,
    /// Stable `x^3 * y + y^3 * x = k`.
    Stable,
}

/// Closed lending action selector for Aave / Moonwell / Morpho.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 4-verb lending action selector"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LendingOp {
    /// Supply / mint collateral.
    Supply,
    /// Withdraw / redeem collateral.
    Withdraw,
    /// Borrow debt.
    Borrow,
    /// Repay debt.
    Repay,
}

/// Closed request enum accepted by [`ProtocolAdapter::build_action`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed static protocol action request ontology across Tier-1 and Top-50 adapters"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActionRequest {
    /// WETH9 `deposit()` (native ETH -> WETH 1:1).
    WethWrap {
        /// Target chain.
        chain: Chain,
        /// WETH contract address.
        weth: Address,
        /// Exact ETH wei amount to wrap.
        amount_wei: U256,
    },
    /// WETH9 `withdraw(wad)` (WETH -> native ETH 1:1).
    WethUnwrap {
        /// Target chain.
        chain: Chain,
        /// WETH contract address.
        weth: Address,
        /// Exact WETH amount to unwrap.
        amount_wei: U256,
    },
    /// Solidly v2 (`AerodromeV2` / `VelodromeV2`) exact-in swap.
    SolidlyV2Swap {
        /// Target chain (`Base` or `Optimism`).
        chain: Chain,
        /// Solidly Router address.
        router: Address,
        /// Solidly Factory address embedded in `Route`.
        factory: Address,
        /// Input token.
        token_in: Address,
        /// Output token.
        token_out: Address,
        /// Volatile vs stable pool flag.
        flavor: SolidlyPoolFlavor,
        /// Exact input amount.
        amount_in: U256,
        /// Minimum output amount.
        min_out: U256,
        /// Pinned recipient address.
        recipient: Address,
        /// Transaction deadline timestamp.
        deadline: U256,
    },
    /// Solidly Gauge `deposit` / `withdraw` / `getReward`.
    SolidlyGauge {
        /// Target chain.
        chain: Chain,
        /// Gauge contract address.
        gauge: Address,
        /// Optional LP token requiring approval on `Deposit`.
        lp_token: Option<Address>,
        /// Verb (`Deposit`, `Withdraw`, or `Claim`).
        verb: ProtocolVerb,
        /// Amount to stake/unstake (`U256::ZERO` for `Claim`).
        amount: U256,
        /// Account claiming rewards.
        account: Address,
    },
    /// Slipstream CL (`AerodromeSlipstream` / `VelodromeSlipstream`) exact-in single swap.
    SlipstreamSwap {
        /// Target chain.
        chain: Chain,
        /// `CLSwapRouter` address.
        router: Address,
        /// Input token.
        token_in: Address,
        /// Output token.
        token_out: Address,
        /// Signed pool `tickSpacing` (`int24`).
        tick_spacing: i32,
        /// Exact input amount.
        amount_in: U256,
        /// Minimum output amount.
        min_out: U256,
        /// Pinned recipient.
        recipient: Address,
        /// Swap deadline.
        deadline: U256,
    },
    /// Aave v2 or v3 `supply`/`deposit`/`withdraw`/`borrow`/`repay`.
    AavePoolAction {
        /// Target chain.
        chain: Chain,
        /// Lending pool proxy address.
        pool: Address,
        /// Underlying reserve token address.
        asset: Address,
        /// Action verb.
        op: LendingOp,
        /// Amount in asset smallest units.
        amount: U256,
        /// Account (`onBehalfOf` or `to`).
        account: Address,
    },
    /// Aave v4 `Spoke` `supply`/`withdraw`/`borrow`/`repay`.
    AaveV4SpokeAction {
        /// Target chain (`EthereumMainnet`).
        chain: Chain,
        /// Spoke contract address.
        spoke: Address,
        /// Underlying asset (for allowance on `Supply`/`Repay`).
        asset: Address,
        /// Spoke reserve ID.
        reserve_id: U256,
        /// Action verb.
        op: LendingOp,
        /// Amount in reserve units.
        amount: U256,
        /// Account (`onBehalfOf`).
        account: Address,
    },
    /// Moonwell Core (`MErc20Delegator` / `Comptroller`) action.
    MoonwellCoreAction {
        /// Target chain (`Base` or `Optimism`).
        chain: Chain,
        /// Target mToken (or Comptroller for `Claim`).
        target: Address,
        /// Underlying ERC-20 token (for approval on `Supply`/`Repay`).
        underlying: Address,
        /// Verb (`Deposit`, `Withdraw`, `Borrow`, `Repay`, `Claim`).
        verb: ProtocolVerb,
        /// Amount (underlying or mTokens on `Withdraw`; `0` on `Claim`).
        amount: U256,
        /// Holder address (used on `Claim`).
        account: Address,
    },
    /// Beefy Vault V7 `deposit` or `withdraw`.
    BeefyV7Action {
        /// Target chain.
        chain: Chain,
        /// Beefy Vault V7 proxy/clone address.
        vault: Address,
        /// Want token address (for approval on `Deposit`).
        want_token: Address,
        /// Verb (`Deposit` or `Withdraw`).
        verb: ProtocolVerb,
        /// Deposit want amount or withdraw share amount.
        amount: U256,
    },
    /// Beefy CLM (`BeefyVaultConcLiq`) dual-asset `deposit` or `withdraw`.
    BeefyClmAction {
        /// Target chain.
        chain: Chain,
        /// CLM vault address.
        vault: Address,
        /// Token 0 address.
        token0: Address,
        /// Token 1 address.
        token1: Address,
        /// Verb (`Deposit` or `Withdraw`).
        verb: ProtocolVerb,
        /// `amount0` on `Deposit`, or `shares` on `Withdraw`.
        primary_amount: U256,
        /// `amount1` on `Deposit`, or `min_amount0` on `Withdraw`.
        secondary_amount: U256,
        /// `min_shares` on `Deposit`, or `min_amount1` on `Withdraw`.
        min_bound: U256,
    },
    /// Pendle v4 Router Diamond action (`Swap`, `Deposit`, `Withdraw`, `Claim`).
    PendleV4Action {
        /// Target chain.
        chain: Chain,
        /// `PendleRouterV4` Diamond address.
        router: Address,
        /// Target Pendle market or YT address.
        market_or_yt: Address,
        /// SY token address (for approval/claim).
        sy_token: Address,
        /// Verb (`Swap`, `Deposit`, `Withdraw`, `Claim`).
        verb: ProtocolVerb,
        /// Primary amount (`sy_in` / `py_in`).
        amount_primary: U256,
        /// Secondary amount (`pt_desired` on dual add, or `0`).
        amount_secondary: U256,
        /// Minimum output slippage bound.
        min_out: U256,
        /// Receiver / user address.
        receiver: Address,
    },
    /// Spectra v2 `PrincipalToken` `depositIBT`, `redeemForIBT`, or `claimYield`.
    SpectraV2Action {
        /// Target chain.
        chain: Chain,
        /// `SpectraPrincipalToken` address.
        principal_token: Address,
        /// Underlying ERC-4626 `IBT` address (for approval on `Deposit`).
        ibt_token: Address,
        /// Verb (`Deposit`, `Withdraw`, `Claim`).
        verb: ProtocolVerb,
        /// Amount (`ibts` on `Deposit`, `pt_shares` on `Withdraw`, `min_assets` on `Claim`).
        amount: U256,
        /// Receiver / owner address.
        receiver: Address,
    },
    /// Makina `Depositor`/`Redeemer`/`SecurityModule` vault action.
    MakinaVaultAction {
        /// Target chain.
        chain: Chain,
        /// Target Makina contract (`Depositor`, `Redeemer`, or `SecurityModule`).
        target: Address,
        /// Input token (accounting asset or Machine share token) requiring approval.
        input_token: Address,
        /// Verb (`Deposit`, `Withdraw`, `Update`).
        verb: ProtocolVerb,
        /// Asset or share amount.
        amount: U256,
        /// Minimum shares / assets bound.
        min_out: U256,
        /// Receiver address.
        receiver: Address,
    },
    /// Uniswap v2 `Router02.swapExactTokensForTokens`.
    UniV2Swap {
        /// Target chain.
        chain: Chain,
        /// `UniswapV2Router02` address.
        router: Address,
        /// Input token.
        token_in: Address,
        /// Output token.
        token_out: Address,
        /// Exact input amount.
        amount_in: U256,
        /// Minimum output amount.
        min_out: U256,
        /// Recipient address.
        recipient: Address,
        /// Swap deadline.
        deadline: U256,
    },
    /// Uniswap v3 `SwapRouter02.exactInputSingle`.
    UniV3Swap {
        /// Target chain.
        chain: Chain,
        /// `SwapRouter02` address.
        router: Address,
        /// Input token.
        token_in: Address,
        /// Output token.
        token_out: Address,
        /// Fee tier (`500`, `3000`, `10000`).
        fee_ppm: u32,
        /// Exact input amount.
        amount_in: U256,
        /// Minimum output amount.
        min_out: U256,
        /// Recipient address.
        recipient: Address,
    },
    /// Curve StableSwap-NG `exchange(i, j, dx, minDy, receiver)`.
    CurveSwap {
        /// Target chain.
        chain: Chain,
        /// Curve pool address.
        pool: Address,
        /// Input coin address (for approval).
        token_in: Address,
        /// Input coin index `i`.
        i: i128,
        /// Output coin index `j`.
        j: i128,
        /// Input amount `dx`.
        dx: U256,
        /// Minimum output `minDy`.
        min_dy: U256,
        /// Recipient address.
        receiver: Address,
    },
    /// Morpho Blue isolated market lending action.
    MorphoBlueAction {
        /// Target chain.
        chain: Chain,
        /// `MorphoBlue` singleton address.
        morpho: Address,
        /// Market parameters tuple.
        market_params: tier2_abi::MarketParams,
        /// Action verb.
        op: LendingOp,
        /// Asset amount.
        assets: U256,
        /// Share amount (`0` when specifying `assets`).
        shares: U256,
        /// Account / receiver address.
        account: Address,
    },
    /// Generic ERC-4626 `deposit` / `redeem`.
    Erc4626Action {
        /// Target chain.
        chain: Chain,
        /// Vault address.
        vault: Address,
        /// Underlying asset address (for approval on `Deposit`).
        asset: Address,
        /// Verb (`Deposit` or `Withdraw`).
        verb: ProtocolVerb,
        /// Assets (on `Deposit`) or shares (on `Withdraw`).
        amount: U256,
        /// Receiver / owner address.
        account: Address,
    },
    /// Lido `wstETH.wrap` / `unwrap`.
    WstEthAction {
        /// Target chain (`EthereumMainnet`).
        chain: Chain,
        /// `wstETH` contract address.
        wsteth: Address,
        /// `stETH` token address (for approval on `Deposit`).
        steth: Address,
        /// Verb (`Deposit` = wrap, `Withdraw` = unwrap).
        verb: ProtocolVerb,
        /// Amount to wrap or unwrap.
        amount: U256,
    },
}

/// Staking state of a CLMM / Solidly LP position (explicitly controls swap-fee vs AERO/VELO toggle).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed gauge staking state distinguishing swap fees vs ve(3,3) incentive emissions"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GaugeStakingStatus {
    /// Held directly by owner: earns pool swap fees, zero gauge emissions.
    Unstaked,
    /// Staked in an Aerodrome / Velodrome Gauge: swap fees go to voters, owner earns AERO/VELO.
    StakedInGauge,
}

/// Raw onchain position snapshot fed into [`ProtocolAdapter::decompose_position`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawPositionState {
    /// Chain where this position resides.
    pub chain: Chain,
    /// Custody-root asset identifier (unique claim preventing double-counting, Failure Case #9).
    pub custody_root: AssetId,
    /// Contributed principal in base-currency units.
    pub principal_base: U256,
    /// Current mark value of the position in base-currency units (gross of debt).
    pub gross_value_base: U256,
    /// Uncollected swap fees in base-currency units.
    pub uncollected_swap_fees_base: U256,
    /// Pending claimable incentive emissions in base-currency units (e.g., AERO, VELO, WELL, PENDLE).
    pub pending_incentives_base: U256,
    /// Borrowed debt liability in base-currency units (`0` for non-borrowing positions).
    pub debt_base: U256,
    /// Weighted liquidation threshold in basis points (`0..=10_000`; `0` if non-lending).
    pub liquidation_threshold_bps: u32,
    /// Protocol exit/withdrawal fee in basis points (`0..=10_000`, e.g., Beefy V7 `withdrawalFee`).
    pub exit_fee_bps: u32,
    /// Gauge staking toggle (critical for Aerodrome/Velodrome Slipstream).
    pub staking_status: GaugeStakingStatus,
    /// Optional maturity timestamp (`Pendle` / `Spectra`).
    pub maturity_timestamp: Option<u64>,
    /// Optional cooldown lockup status (`Makina` `SecurityModule` / `Ethena` sUSDe).
    pub cooldown_status: CooldownStatus,
}

/// Single yield or cost bucket emitted by [`ProtocolAdapter::decompose_position`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecomposedYieldSlice {
    /// Attribution category aligned 1:1 with `hpm_domain::YieldComponentKind`.
    pub kind: YieldComponentKind,
    /// Magnitude in base-currency smallest units.
    pub amount_base: U256,
}

/// Normalized position decomposition emitted to `hpm-accounting` (`SPEC-05 §3.2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PositionDecomposition {
    /// Protocol that produced this decomposition.
    pub protocol: ProtocolId,
    /// Unique custody-root claim preventing portfolio double-counting.
    pub custody_root: AssetId,
    /// Receipt standard of the held position.
    pub receipt_standard: ReceiptStandard,
    /// Explicit valuation outcome (`Valued` vs `Locked` during cooldown).
    pub valuation_outcome: ValuationOutcome,
    /// Optional maturity lifecycle phase for Pendle/Spectra.
    pub maturity_phase: Option<MaturityPhase>,
    /// Optional lending health ratio (`Health::NoDebt` or exact collateral/debt ratio).
    pub health: Option<Health>,
    /// Separated yield/fee/principal/liability attribution buckets.
    pub components: SmallVec<[DecomposedYieldSlice; 6]>,
}

impl ProtocolAdapter {
    /// Builds a deterministic, zero-`dyn` [`ActionExpansion`] with exact `alloy-sol-types`
    /// calldata and allowance requirements (`SPEC-05 §3.2`).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::UnsupportedChain`], [`ProtocolError::UnsupportedVerb`], or
    /// [`ProtocolError::InvalidParameters`] if the request does not match this adapter.
    #[expect(
        clippy::too_many_lines,
        reason = "closed exhaustive static dispatch across all Tier-1 and Top-50 adapter actions"
    )]
    pub fn build_action(
        self,
        req: &ActionRequest,
        _registry: &ContractRegistry,
    ) -> Result<ActionExpansion, ProtocolError> {
        let desc = self.descriptor();
        let make = |chain: Chain,
                    verb: ProtocolVerb,
                    steps: SmallVec<[ActionCallStep; 4]>,
                    allowances: SmallVec<[AllowanceRequirement; 2]>,
                    estimated_gas: u64|
         -> Result<ActionExpansion, ProtocolError> {
            self.ensure_supported(chain, verb)?;
            Ok(ActionExpansion {
                protocol: desc.id,
                chain,
                verb,
                steps,
                allowances,
                output_receipt_standard: desc.custody.receipt_standard,
                sy_composability: desc.custody.sy_composability,
                estimated_gas,
            })
        };

        match (self, req) {
            (
                Self::Weth,
                ActionRequest::WethWrap {
                    chain,
                    weth,
                    amount_wei,
                },
            ) => make(
                *chain,
                ProtocolVerb::Deposit,
                smallvec![ActionCallStep {
                    target: *weth,
                    value_wei: *amount_wei,
                    calldata: encode_weth_deposit(),
                    label: "weth9_deposit",
                }],
                SmallVec::new(),
                45_000,
            ),
            (
                Self::Weth,
                ActionRequest::WethUnwrap {
                    chain,
                    weth,
                    amount_wei,
                },
            ) => make(
                *chain,
                ProtocolVerb::Withdraw,
                smallvec![ActionCallStep {
                    target: *weth,
                    value_wei: U256::ZERO,
                    calldata: encode_weth_withdraw(*amount_wei),
                    label: "weth9_withdraw",
                }],
                SmallVec::new(),
                40_000,
            ),
            (
                Self::AerodromeV2 | Self::VelodromeV2,
                ActionRequest::SolidlyV2Swap {
                    chain,
                    router,
                    factory,
                    token_in,
                    token_out,
                    flavor,
                    amount_in,
                    min_out,
                    recipient,
                    deadline,
                },
            ) => {
                let stable = matches!(flavor, SolidlyPoolFlavor::Stable);
                let calldata = Bytes::from(
                    solidly_v2_abi::swapExactTokensForTokensCall {
                        amountIn: *amount_in,
                        amountOutMin: *min_out,
                        routes: vec![solidly_v2_abi::Route {
                            from: *token_in,
                            to: *token_out,
                            stable,
                            factory: *factory,
                        }],
                        to: *recipient,
                        deadline: *deadline,
                    }
                    .abi_encode(),
                );
                let gas = if stable { 135_000 } else { 110_000 };
                make(
                    *chain,
                    ProtocolVerb::Swap,
                    smallvec![ActionCallStep {
                        target: *router,
                        value_wei: U256::ZERO,
                        calldata,
                        label: "solidly_v2_swap",
                    }],
                    smallvec![AllowanceRequirement {
                        token: *token_in,
                        spender: *router,
                        amount: *amount_in,
                    }],
                    gas,
                )
            }
            (
                Self::AerodromeV2
                | Self::VelodromeV2
                | Self::AerodromeSlipstream
                | Self::VelodromeSlipstream,
                ActionRequest::SolidlyGauge {
                    chain,
                    gauge,
                    lp_token,
                    verb,
                    amount,
                    account,
                },
            ) => {
                let (calldata, label, allowances) = match verb {
                    ProtocolVerb::Deposit => {
                        let mut allow = SmallVec::new();
                        if let Some(lp) = lp_token {
                            allow.push(AllowanceRequirement {
                                token: *lp,
                                spender: *gauge,
                                amount: *amount,
                            });
                        }
                        (
                            Bytes::from(
                                solidly_v2_abi::depositCall { amount: *amount }.abi_encode(),
                            ),
                            "solidly_gauge_deposit",
                            allow,
                        )
                    }
                    ProtocolVerb::Withdraw => (
                        Bytes::from(solidly_v2_abi::withdrawCall { amount: *amount }.abi_encode()),
                        "solidly_gauge_withdraw",
                        SmallVec::new(),
                    ),
                    ProtocolVerb::Claim => (
                        Bytes::from(
                            solidly_v2_abi::getRewardCall { account: *account }.abi_encode(),
                        ),
                        "solidly_gauge_claim_reward",
                        SmallVec::new(),
                    ),
                    other => {
                        return Err(ProtocolError::UnsupportedVerb {
                            protocol: desc.id,
                            verb: *other,
                        });
                    }
                };
                make(
                    *chain,
                    *verb,
                    smallvec![ActionCallStep {
                        target: *gauge,
                        value_wei: U256::ZERO,
                        calldata,
                        label,
                    }],
                    allowances,
                    120_000,
                )
            }
            (
                Self::AerodromeSlipstream | Self::VelodromeSlipstream,
                ActionRequest::SlipstreamSwap {
                    chain,
                    router,
                    token_in,
                    token_out,
                    tick_spacing,
                    amount_in,
                    min_out,
                    recipient,
                    deadline,
                },
            ) => {
                let ts_i24 = alloy_primitives::Signed::<24, 1>::try_from(*tick_spacing)
                    .map_err(|_| ProtocolError::InvalidParameters("tick_spacing exceeds int24"))?;
                let calldata = Bytes::from(
                    solidly_cl_abi::exactInputSingleCall {
                        params: solidly_cl_abi::ExactInputSingleParams {
                            tokenIn: *token_in,
                            tokenOut: *token_out,
                            tickSpacing: ts_i24,
                            recipient: *recipient,
                            deadline: *deadline,
                            amountIn: *amount_in,
                            amountOutMinimum: *min_out,
                            sqrtPriceLimitX96: alloy_primitives::Uint::<160, 3>::ZERO,
                        },
                    }
                    .abi_encode(),
                );
                make(
                    *chain,
                    ProtocolVerb::Swap,
                    smallvec![ActionCallStep {
                        target: *router,
                        value_wei: U256::ZERO,
                        calldata,
                        label: "slipstream_exact_input_single",
                    }],
                    smallvec![AllowanceRequirement {
                        token: *token_in,
                        spender: *router,
                        amount: *amount_in,
                    }],
                    150_000,
                )
            }
            (
                Self::AaveV2
                | Self::AaveV3
                | Self::LendingIsolated(ProtocolId::Spark | ProtocolId::Seamless),
                ActionRequest::AavePoolAction {
                    chain,
                    pool,
                    asset,
                    op,
                    amount,
                    account,
                },
            ) => {
                let (verb, calldata, label, needs_approval) = match op {
                    LendingOp::Supply => {
                        let cd = if matches!(self, Self::AaveV2) {
                            encode_aave_v2_deposit(*asset, *amount, *account)
                        } else {
                            encode_aave_v3_supply(*asset, *amount, *account)
                        };
                        (ProtocolVerb::Deposit, cd, "aave_supply", true)
                    }
                    LendingOp::Withdraw => (
                        ProtocolVerb::Withdraw,
                        encode_aave_withdraw(*asset, *amount, *account),
                        "aave_withdraw",
                        false,
                    ),
                    LendingOp::Borrow => (
                        ProtocolVerb::Borrow,
                        encode_aave_borrow(*asset, *amount, *account),
                        "aave_borrow",
                        false,
                    ),
                    LendingOp::Repay => (
                        ProtocolVerb::Repay,
                        encode_aave_repay(*asset, *amount, *account),
                        "aave_repay",
                        true,
                    ),
                };
                let mut allowances = SmallVec::new();
                if needs_approval {
                    allowances.push(AllowanceRequirement {
                        token: *asset,
                        spender: *pool,
                        amount: *amount,
                    });
                }
                make(
                    *chain,
                    verb,
                    smallvec![ActionCallStep {
                        target: *pool,
                        value_wei: U256::ZERO,
                        calldata,
                        label,
                    }],
                    allowances,
                    210_000,
                )
            }
            (
                Self::AaveV4,
                ActionRequest::AaveV4SpokeAction {
                    chain,
                    spoke,
                    asset,
                    reserve_id,
                    op,
                    amount,
                    account,
                },
            ) => {
                let (verb, calldata, label, needs_approval) = match op {
                    LendingOp::Supply => (
                        ProtocolVerb::Deposit,
                        encode_aave_v4_supply(*reserve_id, *amount, *account),
                        "aave_v4_spoke_supply",
                        true,
                    ),
                    LendingOp::Withdraw => (
                        ProtocolVerb::Withdraw,
                        encode_aave_v4_withdraw(*reserve_id, *amount, *account),
                        "aave_v4_spoke_withdraw",
                        false,
                    ),
                    LendingOp::Borrow => (
                        ProtocolVerb::Borrow,
                        encode_aave_v4_borrow(*reserve_id, *amount, *account),
                        "aave_v4_spoke_borrow",
                        false,
                    ),
                    LendingOp::Repay => (
                        ProtocolVerb::Repay,
                        encode_aave_v4_repay(*reserve_id, *amount, *account),
                        "aave_v4_spoke_repay",
                        true,
                    ),
                };
                let mut allowances = SmallVec::new();
                if needs_approval {
                    allowances.push(AllowanceRequirement {
                        token: *asset,
                        spender: *spoke,
                        amount: *amount,
                    });
                }
                make(
                    *chain,
                    verb,
                    smallvec![ActionCallStep {
                        target: *spoke,
                        value_wei: U256::ZERO,
                        calldata,
                        label,
                    }],
                    allowances,
                    240_000,
                )
            }
            (
                Self::MoonwellCore,
                ActionRequest::MoonwellCoreAction {
                    chain,
                    target,
                    underlying,
                    verb,
                    amount,
                    account,
                },
            ) => {
                let (calldata, label, needs_approval) = match verb {
                    ProtocolVerb::Deposit => (encode_moonwell_mint(*amount), "moonwell_mint", true),
                    ProtocolVerb::Withdraw => {
                        (encode_moonwell_redeem(*amount), "moonwell_redeem", false)
                    }
                    ProtocolVerb::Borrow => {
                        (encode_moonwell_borrow(*amount), "moonwell_borrow", false)
                    }
                    ProtocolVerb::Repay => (
                        encode_moonwell_repay_borrow(*amount),
                        "moonwell_repay_borrow",
                        true,
                    ),
                    ProtocolVerb::Claim => (
                        encode_moonwell_claim_reward(*account),
                        "moonwell_claim_reward",
                        false,
                    ),
                    other => {
                        return Err(ProtocolError::UnsupportedVerb {
                            protocol: desc.id,
                            verb: *other,
                        });
                    }
                };
                let mut allowances = SmallVec::new();
                if needs_approval {
                    allowances.push(AllowanceRequirement {
                        token: *underlying,
                        spender: *target,
                        amount: *amount,
                    });
                }
                make(
                    *chain,
                    *verb,
                    smallvec![ActionCallStep {
                        target: *target,
                        value_wei: U256::ZERO,
                        calldata,
                        label,
                    }],
                    allowances,
                    195_000,
                )
            }
            (
                Self::BeefyV7,
                ActionRequest::BeefyV7Action {
                    chain,
                    vault,
                    want_token,
                    verb,
                    amount,
                },
            ) => match verb {
                ProtocolVerb::Deposit => make(
                    *chain,
                    ProtocolVerb::Deposit,
                    smallvec![ActionCallStep {
                        target: *vault,
                        value_wei: U256::ZERO,
                        calldata: encode_beefy_v7_deposit(*amount),
                        label: "beefy_v7_deposit",
                    }],
                    smallvec![AllowanceRequirement {
                        token: *want_token,
                        spender: *vault,
                        amount: *amount,
                    }],
                    180_000,
                ),
                ProtocolVerb::Withdraw => make(
                    *chain,
                    ProtocolVerb::Withdraw,
                    smallvec![ActionCallStep {
                        target: *vault,
                        value_wei: U256::ZERO,
                        calldata: encode_beefy_v7_withdraw(*amount),
                        label: "beefy_v7_withdraw",
                    }],
                    SmallVec::new(),
                    200_000,
                ),
                other => Err(ProtocolError::UnsupportedVerb {
                    protocol: desc.id,
                    verb: *other,
                }),
            },
            (
                Self::BeefyClm,
                ActionRequest::BeefyClmAction {
                    chain,
                    vault,
                    token0,
                    token1,
                    verb,
                    primary_amount,
                    secondary_amount,
                    min_bound,
                },
            ) => match verb {
                ProtocolVerb::Deposit => make(
                    *chain,
                    ProtocolVerb::Deposit,
                    smallvec![ActionCallStep {
                        target: *vault,
                        value_wei: U256::ZERO,
                        calldata: encode_beefy_clm_deposit(
                            *primary_amount,
                            *secondary_amount,
                            *min_bound,
                        ),
                        label: "beefy_clm_deposit",
                    }],
                    smallvec![
                        AllowanceRequirement {
                            token: *token0,
                            spender: *vault,
                            amount: *primary_amount,
                        },
                        AllowanceRequirement {
                            token: *token1,
                            spender: *vault,
                            amount: *secondary_amount,
                        },
                    ],
                    320_000,
                ),
                ProtocolVerb::Withdraw => make(
                    *chain,
                    ProtocolVerb::Withdraw,
                    smallvec![ActionCallStep {
                        target: *vault,
                        value_wei: U256::ZERO,
                        calldata: encode_beefy_clm_withdraw(
                            *primary_amount,
                            *secondary_amount,
                            *min_bound,
                        ),
                        label: "beefy_clm_withdraw",
                    }],
                    SmallVec::new(),
                    340_000,
                ),
                other => Err(ProtocolError::UnsupportedVerb {
                    protocol: desc.id,
                    verb: *other,
                }),
            },
            (
                Self::PendleV4,
                ActionRequest::PendleV4Action {
                    chain,
                    router,
                    market_or_yt,
                    sy_token,
                    verb,
                    amount_primary,
                    amount_secondary,
                    min_out,
                    receiver,
                },
            ) => match verb {
                ProtocolVerb::Swap => make(
                    *chain,
                    ProtocolVerb::Swap,
                    smallvec![ActionCallStep {
                        target: *router,
                        value_wei: U256::ZERO,
                        calldata: encode_pendle_swap_sy_for_pt_simple(
                            *receiver,
                            *market_or_yt,
                            *amount_primary,
                            *min_out,
                        ),
                        label: "pendle_swap_sy_for_pt",
                    }],
                    smallvec![AllowanceRequirement {
                        token: *sy_token,
                        spender: *router,
                        amount: *amount_primary,
                    }],
                    240_000,
                ),
                ProtocolVerb::Deposit => make(
                    *chain,
                    ProtocolVerb::Deposit,
                    smallvec![ActionCallStep {
                        target: *router,
                        value_wei: U256::ZERO,
                        calldata: encode_pendle_add_liquidity_dual(
                            *receiver,
                            *market_or_yt,
                            *amount_primary,
                            *amount_secondary,
                            *min_out,
                        ),
                        label: "pendle_add_liquidity_dual",
                    }],
                    smallvec![AllowanceRequirement {
                        token: *sy_token,
                        spender: *router,
                        amount: *amount_primary,
                    }],
                    280_000,
                ),
                ProtocolVerb::Withdraw => make(
                    *chain,
                    ProtocolVerb::Withdraw,
                    smallvec![ActionCallStep {
                        target: *router,
                        value_wei: U256::ZERO,
                        calldata: encode_pendle_redeem_py_to_sy(
                            *receiver,
                            *market_or_yt,
                            *amount_primary,
                            *min_out,
                        ),
                        label: "pendle_redeem_py_to_sy",
                    }],
                    SmallVec::new(),
                    220_000,
                ),
                ProtocolVerb::Claim => make(
                    *chain,
                    ProtocolVerb::Claim,
                    smallvec![ActionCallStep {
                        target: *router,
                        value_wei: U256::ZERO,
                        calldata: encode_pendle_claim_interest_and_rewards(
                            *receiver,
                            &[*sy_token],
                            &[*market_or_yt],
                            &[],
                        ),
                        label: "pendle_claim_interest_and_rewards",
                    }],
                    SmallVec::new(),
                    210_000,
                ),
                other => Err(ProtocolError::UnsupportedVerb {
                    protocol: desc.id,
                    verb: *other,
                }),
            },
            (
                Self::SpectraV2,
                ActionRequest::SpectraV2Action {
                    chain,
                    principal_token,
                    ibt_token,
                    verb,
                    amount,
                    receiver,
                },
            ) => match verb {
                ProtocolVerb::Deposit => make(
                    *chain,
                    ProtocolVerb::Deposit,
                    smallvec![ActionCallStep {
                        target: *principal_token,
                        value_wei: U256::ZERO,
                        calldata: encode_spectra_deposit_ibt(*amount, *receiver, *receiver),
                        label: "spectra_deposit_ibt",
                    }],
                    smallvec![AllowanceRequirement {
                        token: *ibt_token,
                        spender: *principal_token,
                        amount: *amount,
                    }],
                    220_000,
                ),
                ProtocolVerb::Withdraw => make(
                    *chain,
                    ProtocolVerb::Withdraw,
                    smallvec![ActionCallStep {
                        target: *principal_token,
                        value_wei: U256::ZERO,
                        calldata: encode_spectra_redeem_for_ibt(*amount, *receiver, *receiver),
                        label: "spectra_redeem_for_ibt",
                    }],
                    SmallVec::new(),
                    210_000,
                ),
                ProtocolVerb::Claim => make(
                    *chain,
                    ProtocolVerb::Claim,
                    smallvec![ActionCallStep {
                        target: *principal_token,
                        value_wei: U256::ZERO,
                        calldata: encode_spectra_claim_yield(*receiver, *amount),
                        label: "spectra_claim_yield",
                    }],
                    SmallVec::new(),
                    160_000,
                ),
                other => Err(ProtocolError::UnsupportedVerb {
                    protocol: desc.id,
                    verb: *other,
                }),
            },
            (
                Self::MakinaMachine,
                ActionRequest::MakinaVaultAction {
                    chain,
                    target,
                    input_token,
                    verb,
                    amount,
                    min_out,
                    receiver,
                },
            ) => match verb {
                ProtocolVerb::Deposit => make(
                    *chain,
                    ProtocolVerb::Deposit,
                    smallvec![ActionCallStep {
                        target: *target,
                        value_wei: U256::ZERO,
                        calldata: encode_makina_deposit(*amount, *receiver, *min_out, B256::ZERO),
                        label: "makina_deposit",
                    }],
                    smallvec![AllowanceRequirement {
                        token: *input_token,
                        spender: *target,
                        amount: *amount,
                    }],
                    230_000,
                ),
                ProtocolVerb::Withdraw => make(
                    *chain,
                    ProtocolVerb::Withdraw,
                    smallvec![ActionCallStep {
                        target: *target,
                        value_wei: U256::ZERO,
                        calldata: encode_makina_request_redeem(*amount, *receiver, *min_out),
                        label: "makina_request_redeem",
                    }],
                    smallvec![AllowanceRequirement {
                        token: *input_token,
                        spender: *target,
                        amount: *amount,
                    }],
                    210_000,
                ),
                ProtocolVerb::Update => {
                    let cd = if min_out.is_zero() {
                        encode_makina_sm_start_cooldown(*amount, *receiver)
                    } else {
                        encode_makina_sm_lock(*amount, *receiver, *min_out)
                    };
                    make(
                        *chain,
                        ProtocolVerb::Update,
                        smallvec![ActionCallStep {
                            target: *target,
                            value_wei: U256::ZERO,
                            calldata: cd,
                            label: "makina_security_module_update",
                        }],
                        smallvec![AllowanceRequirement {
                            token: *input_token,
                            spender: *target,
                            amount: *amount,
                        }],
                        220_000,
                    )
                }
                other => Err(ProtocolError::UnsupportedVerb {
                    protocol: desc.id,
                    verb: *other,
                }),
            },
            (
                Self::UniswapV2 | Self::PerpSpotVault(ProtocolId::SushiSwap),
                ActionRequest::UniV2Swap {
                    chain,
                    router,
                    token_in,
                    token_out,
                    amount_in,
                    min_out,
                    recipient,
                    deadline,
                },
            ) => make(
                *chain,
                ProtocolVerb::Swap,
                smallvec![ActionCallStep {
                    target: *router,
                    value_wei: U256::ZERO,
                    calldata: Bytes::from(
                        uni_v2_abi::swapExactTokensForTokensCall {
                            amountIn: *amount_in,
                            amountOutMin: *min_out,
                            path: vec![*token_in, *token_out],
                            to: *recipient,
                            deadline: *deadline,
                        }
                        .abi_encode(),
                    ),
                    label: "univ2_swap_exact_tokens",
                }],
                smallvec![AllowanceRequirement {
                    token: *token_in,
                    spender: *router,
                    amount: *amount_in,
                }],
                105_000,
            ),
            (
                Self::UniswapV3
                | Self::PerpSpotVault(ProtocolId::PancakeSwapV3 | ProtocolId::SushiSwap),
                ActionRequest::UniV3Swap {
                    chain,
                    router,
                    token_in,
                    token_out,
                    fee_ppm,
                    amount_in,
                    min_out,
                    recipient,
                },
            ) => {
                let fee_u24 = alloy_primitives::Uint::<24, 1>::try_from(*fee_ppm)
                    .map_err(|_| ProtocolError::InvalidParameters("UniV3 fee exceeds uint24"))?;
                let calldata = Bytes::from(
                    uni_v3_abi::exactInputSingleCall {
                        params: uni_v3_abi::ExactInputSingleParams {
                            tokenIn: *token_in,
                            tokenOut: *token_out,
                            fee: fee_u24,
                            recipient: *recipient,
                            amountIn: *amount_in,
                            amountOutMinimum: *min_out,
                            sqrtPriceLimitX96: alloy_primitives::Uint::<160, 3>::ZERO,
                        },
                    }
                    .abi_encode(),
                );
                make(
                    *chain,
                    ProtocolVerb::Swap,
                    smallvec![ActionCallStep {
                        target: *router,
                        value_wei: U256::ZERO,
                        calldata,
                        label: "univ3_exact_input_single",
                    }],
                    smallvec![AllowanceRequirement {
                        token: *token_in,
                        spender: *router,
                        amount: *amount_in,
                    }],
                    145_000,
                )
            }
            (
                Self::CurveStableSwapNg(_),
                ActionRequest::CurveSwap {
                    chain,
                    pool,
                    token_in,
                    i,
                    j,
                    dx,
                    min_dy,
                    receiver,
                },
            ) => make(
                *chain,
                ProtocolVerb::Swap,
                smallvec![ActionCallStep {
                    target: *pool,
                    value_wei: U256::ZERO,
                    calldata: encode_curve_exchange(*i, *j, *dx, *min_dy, *receiver),
                    label: "curve_ng_exchange",
                }],
                smallvec![AllowanceRequirement {
                    token: *token_in,
                    spender: *pool,
                    amount: *dx,
                }],
                165_000,
            ),
            (
                Self::LendingIsolated(ProtocolId::MorphoBlue),
                ActionRequest::MorphoBlueAction {
                    chain,
                    morpho,
                    market_params,
                    op,
                    assets,
                    shares,
                    account,
                },
            ) => {
                let mp = tier2_abi::MarketParams {
                    loanToken: market_params.loanToken,
                    collateralToken: market_params.collateralToken,
                    oracle: market_params.oracle,
                    irm: market_params.irm,
                    lltv: market_params.lltv,
                };
                let loan_token = market_params.loanToken;
                let (verb, calldata, label, needs_approval) = match op {
                    LendingOp::Supply => (
                        ProtocolVerb::Deposit,
                        encode_morpho_supply(mp, *assets, *shares, *account),
                        "morpho_supply",
                        true,
                    ),
                    LendingOp::Withdraw => (
                        ProtocolVerb::Withdraw,
                        encode_morpho_withdraw(mp, *assets, *shares, *account, *account),
                        "morpho_withdraw",
                        false,
                    ),
                    LendingOp::Borrow => (
                        ProtocolVerb::Borrow,
                        encode_morpho_borrow(mp, *assets, *shares, *account, *account),
                        "morpho_borrow",
                        false,
                    ),
                    LendingOp::Repay => (
                        ProtocolVerb::Repay,
                        encode_morpho_repay(mp, *assets, *shares, *account),
                        "morpho_repay",
                        true,
                    ),
                };
                let mut allowances = SmallVec::new();
                if needs_approval {
                    allowances.push(AllowanceRequirement {
                        token: loan_token,
                        spender: *morpho,
                        amount: *assets,
                    });
                }
                make(
                    *chain,
                    verb,
                    smallvec![ActionCallStep {
                        target: *morpho,
                        value_wei: U256::ZERO,
                        calldata,
                        label,
                    }],
                    allowances,
                    185_000,
                )
            }
            (
                Self::MoonwellMetaMorpho
                | Self::Erc4626Vault(_)
                | Self::LiquidStaking(ProtocolId::Ethena)
                | Self::LendingIsolated(
                    ProtocolId::EulerV2
                    | ProtocolId::Fluid
                    | ProtocolId::Frax
                    | ProtocolId::Silo
                    | ProtocolId::Gearbox
                    | ProtocolId::CurveLlamaLend,
                ),
                ActionRequest::Erc4626Action {
                    chain,
                    vault,
                    asset,
                    verb,
                    amount,
                    account,
                },
            ) => match verb {
                ProtocolVerb::Deposit => make(
                    *chain,
                    ProtocolVerb::Deposit,
                    smallvec![ActionCallStep {
                        target: *vault,
                        value_wei: U256::ZERO,
                        calldata: encode_erc4626_deposit(*amount, *account),
                        label: "erc4626_deposit",
                    }],
                    smallvec![AllowanceRequirement {
                        token: *asset,
                        spender: *vault,
                        amount: *amount,
                    }],
                    95_000,
                ),
                ProtocolVerb::Withdraw => make(
                    *chain,
                    ProtocolVerb::Withdraw,
                    smallvec![ActionCallStep {
                        target: *vault,
                        value_wei: U256::ZERO,
                        calldata: encode_erc4626_redeem(*amount, *account, *account),
                        label: "erc4626_redeem",
                    }],
                    SmallVec::new(),
                    95_000,
                ),
                other => Err(ProtocolError::UnsupportedVerb {
                    protocol: desc.id,
                    verb: *other,
                }),
            },
            (
                Self::LiquidStaking(ProtocolId::Lido),
                ActionRequest::WstEthAction {
                    chain,
                    wsteth,
                    steth,
                    verb,
                    amount,
                },
            ) => match verb {
                ProtocolVerb::Deposit => make(
                    *chain,
                    ProtocolVerb::Deposit,
                    smallvec![ActionCallStep {
                        target: *wsteth,
                        value_wei: U256::ZERO,
                        calldata: encode_wsteth_wrap(*amount),
                        label: "lido_wsteth_wrap",
                    }],
                    smallvec![AllowanceRequirement {
                        token: *steth,
                        spender: *wsteth,
                        amount: *amount,
                    }],
                    85_000,
                ),
                ProtocolVerb::Withdraw => make(
                    *chain,
                    ProtocolVerb::Withdraw,
                    smallvec![ActionCallStep {
                        target: *wsteth,
                        value_wei: U256::ZERO,
                        calldata: encode_wsteth_unwrap(*amount),
                        label: "lido_wsteth_unwrap",
                    }],
                    SmallVec::new(),
                    80_000,
                ),
                other => Err(ProtocolError::UnsupportedVerb {
                    protocol: desc.id,
                    verb: *other,
                }),
            },
            _ => Err(ProtocolError::InvalidParameters(
                "ActionRequest variant does not match selected ProtocolAdapter",
            )),
        }
    }

    /// Decomposes raw onchain position metrics into normalized `YieldComponentKind` buckets,
    /// custody-root identity, maturity phase, cooldown lock state, and lending [`Health`]
    /// (`SPEC-05 §3.2`).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::InvalidParameters`] or [`ProtocolError::Math`] on invalid fee or
    /// liquidation-threshold basis points.
    pub fn decompose_position(
        self,
        pos: &RawPositionState,
        now_timestamp: u64,
    ) -> Result<PositionDecomposition, ProtocolError> {
        let desc = self.descriptor();
        let mut components: SmallVec<[DecomposedYieldSlice; 6]> = SmallVec::new();

        components.push(DecomposedYieldSlice {
            kind: YieldComponentKind::Principal,
            amount_base: pos.principal_base,
        });

        let organic_gain = pos.gross_value_base.saturating_sub(pos.principal_base);
        if !organic_gain.is_zero() {
            components.push(DecomposedYieldSlice {
                kind: desc.yield_meta.primary_yield,
                amount_base: organic_gain,
            });
        }

        // Aerodrome & Velodrome Slipstream CL gauge toggle (SPEC-05 §4.2, §4.3):
        // - Staked in CLGauge: 100% swap fees go to veAERO/veVELO voters; LP earns emissions ONLY.
        // - Unstaked: LP earns swap fees ONLY; zero emissions.
        match (self, pos.staking_status) {
            (
                Self::AerodromeSlipstream | Self::VelodromeSlipstream,
                GaugeStakingStatus::StakedInGauge,
            ) => {
                if !pos.pending_incentives_base.is_zero() {
                    components.push(DecomposedYieldSlice {
                        kind: YieldComponentKind::IncentiveEmissions,
                        amount_base: pos.pending_incentives_base,
                    });
                }
            }
            (
                Self::AerodromeSlipstream | Self::VelodromeSlipstream,
                GaugeStakingStatus::Unstaked,
            ) => {
                if !pos.uncollected_swap_fees_base.is_zero() {
                    components.push(DecomposedYieldSlice {
                        kind: YieldComponentKind::SwapFees,
                        amount_base: pos.uncollected_swap_fees_base,
                    });
                }
            }
            _ => {
                if !pos.uncollected_swap_fees_base.is_zero() {
                    components.push(DecomposedYieldSlice {
                        kind: YieldComponentKind::SwapFees,
                        amount_base: pos.uncollected_swap_fees_base,
                    });
                }
                if !pos.pending_incentives_base.is_zero() {
                    components.push(DecomposedYieldSlice {
                        kind: YieldComponentKind::IncentiveEmissions,
                        amount_base: pos.pending_incentives_base,
                    });
                }
            }
        }

        // Deduct exit/withdrawal fees explicitly (e.g. Beefy V7 strategy withdrawalFee).
        if pos.exit_fee_bps > 0 {
            let eval = evaluate_beefy_v7_shares(
                pos.gross_value_base,
                crate::math::fixed::WAD,
                pos.exit_fee_bps,
            )?;
            if !eval.withdrawal_fee.is_zero() {
                components.push(DecomposedYieldSlice {
                    kind: YieldComponentKind::ProtocolFeesPaid,
                    amount_base: eval.withdrawal_fee,
                });
            }
        }

        // Lending health & borrow liability separation.
        let health = if !pos.debt_base.is_zero() || pos.liquidation_threshold_bps > 0 {
            if !pos.debt_base.is_zero() {
                components.push(DecomposedYieldSlice {
                    kind: YieldComponentKind::BorrowInterestPaid,
                    amount_base: pos.debt_base,
                });
            }
            Some(lt_adjusted_health(
                pos.gross_value_base,
                pos.debt_base,
                pos.liquidation_threshold_bps,
            )?)
        } else {
            None
        };

        let mat = pos
            .maturity_timestamp
            .map(|ts| maturity_phase(ts, now_timestamp));
        let valuation_outcome = lst_valuation_outcome(desc.id, pos.cooldown_status, now_timestamp);

        Ok(PositionDecomposition {
            protocol: desc.id,
            custody_root: pos.custody_root,
            receipt_standard: desc.custody.receipt_standard,
            valuation_outcome,
            maturity_phase: mat,
            health,
            components,
        })
    }

    /// Emits a generalized RPC-only [`DiscoveryProbeSpec`] scoped to this protocol on `chain` for
    /// ANY arbitrary `owner` (`SPEC-05 §3.2, §6`).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::UnsupportedChain`] if this protocol is not deployed on `chain`, or
    /// [`ProtocolError::InvalidParameters`] if `owner == Address::ZERO`.
    pub fn discover_positions(
        self,
        chain: Chain,
        owner: Address,
        registry: &ContractRegistry,
    ) -> Result<DiscoveryProbeSpec, ProtocolError> {
        let desc = self.descriptor();
        if !desc.chains.supports(chain) {
            return Err(ProtocolError::UnsupportedChain {
                protocol: desc.id,
                chain,
            });
        }
        build_chain_discovery_spec(registry, chain, owner, &[desc.id])
    }
}
