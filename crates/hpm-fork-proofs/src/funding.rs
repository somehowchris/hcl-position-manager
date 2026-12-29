//! Funding fresh keys without cheats (design §11.3, ADR-003).
//!
//! A proof party is a [`FreshKey`]: a random key generated for one [`ProofRole`] and admitted by
//! the dev-account rule ([`admit_account`]). [`fund`] gives it assets by real signed transactions
//! only, leg by leg:
//!
//! - [`FundingLeg::Native`]: a signed transfer from anvil dev account #0, the one funder.
//! - [`FundingLeg::UniswapV3ExactIn`]: `SwapRouter02.exactInputSingle`, paid with native value
//!   when the input token is WETH9 (the router wraps it), else from an exact approval.
//! - [`FundingLeg::MetarouterExactIn`]: one Metarouter `CL_SWAP_EXACT_IN` through a pinned pool,
//!   paid by the holder under an exact approval (AERO and B20 stock tokens on base-anvil).
//!
//! Every contract a leg touches is a [`PinnedContract`] row checked live against its codehash
//! before use. Every funding transaction carries [`FUNDING_GAS_LIMIT`], because node estimates
//! for router swaps came out too low in the DS-0 spike. A leg succeeds only when the holder's
//! balance of the output grew by at least the leg's minimum output and no allowance is left.

use std::fmt;

use alloy_primitives::aliases::{U24, U160};
use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_sol_types::{SolCall, SolValue};
use hpm_domain::{AssetId, Bps, Chain};
use hpm_exec::{ExecutionSigner, LocalPrivateKeySigner};
use hpm_rpc::SnapshotHeader;

use crate::abi::{
    BalanceCheckParams, BalanceSpend, CL_SWAP_EXACT_IN, ExactInputSingleParams, SPEND_EXACT,
    SwapExactInParams, approveCall, exactInputSingleCall, executeCall,
};
use crate::accounts::{ProofRole, admit_account};
use crate::error::ForkProofError;
use crate::harness::{EphemeralAnvilHarness, PROOF_TX_GAS_LIMIT};
use crate::pins::{PinnedContract, base};

/// Gas limit of every funding transaction (design §11.3): the harness's [`PROOF_TX_GAS_LIMIT`].
///
/// The node's estimate for a router swap was too low in the DS-0 spike, and a low estimate fails
/// as out of gas.
pub const FUNDING_GAS_LIMIT: u64 = PROOF_TX_GAS_LIMIT;

/// Seconds a funding swap stays valid after the head it was built at.
const SWAP_DEADLINE_SECS: u64 = 3_600;

/// A fresh key generated for one proof role and admitted by the dev-account rule (ADR-003).
///
/// It signs through `hpm-exec` only; the key never leaves it (INV-CLI-06).
#[derive(Debug)]
pub struct FreshKey {
    signer: ExecutionSigner,
    role: ProofRole,
}

impl FreshKey {
    /// Generates a random key for `role`.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::AccountRefused`] for [`ProofRole::Funder`] (only anvil dev
    /// account #0 funds) and [`ForkProofError::Exec`] when no key can be generated.
    pub fn generate(role: ProofRole) -> Result<Self, ForkProofError> {
        let signer = ExecutionSigner::LocalPrivateKey(LocalPrivateKeySigner::random_ephemeral()?);
        admit_account(signer.address(), role)?;
        Ok(Self { signer, role })
    }

    /// The key's address.
    #[must_use]
    pub const fn address(&self) -> Address {
        self.signer.address()
    }

    /// The signer, for transactions the proof sends through the harness.
    #[must_use]
    pub const fn signer(&self) -> &ExecutionSigner {
        &self.signer
    }

    /// The role the key was generated for.
    #[must_use]
    pub const fn role(&self) -> ProofRole {
        self.role
    }
}

/// How much of the holder's input token a swap leg spends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "an exact amount or a share of the balance the leg finds"
)]
pub enum Spend {
    /// Exactly this amount.
    Exact(U256),
    /// This share of the holder's balance when the leg runs, so a leg can spend what an earlier
    /// leg bought. A zero share is refused before any leg runs.
    Share(Bps),
}

impl Spend {
    /// The amount to spend out of `balance`: the exact amount, or `⌊balance · share / 10⁴⌋`.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::AssertionFailed`] for a zero spend, an exact amount above
    /// `balance`, or a share that rounds down to nothing.
    pub fn amount(self, balance: U256) -> Result<U256, ForkProofError> {
        self.amount_of(balance).map_err(SpendRefusal::into_error)
    }

    /// [`Self::amount`], with the refusal still typed.
    fn amount_of(self, balance: U256) -> Result<U256, SpendRefusal> {
        let amount = match self {
            Self::Exact(amount) if amount > balance => {
                return Err(SpendRefusal::AboveBalance { amount, balance });
            }
            Self::Exact(amount) => amount,
            Self::Share(share) => bps_share(balance, share).ok_or(SpendRefusal::Overflow)?,
        };
        if amount.is_zero() {
            Err(SpendRefusal::Nothing { balance })
        } else {
            Ok(amount)
        }
    }

    /// The refusal a spend earns before any leg runs, whatever the balance.
    fn refusal(self) -> Option<SpendRefusal> {
        match self {
            Self::Exact(amount) if amount.is_zero() => Some(SpendRefusal::ZeroSpend),
            Self::Share(share) if share.raw() == 0 => Some(SpendRefusal::ZeroSpend),
            Self::Exact(_) | Self::Share(_) => None,
        }
    }
}

/// Why a funding leg refuses to spend (formatted into [`ForkProofError::AssertionFailed`];
/// `ForkProofError` is not this module's, see the PR-10 defect list).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SpendRefusal {
    /// The leg spends a zero amount or a zero share.
    ZeroSpend,
    /// The leg spends more than the holder has.
    AboveBalance { amount: U256, balance: U256 },
    /// The share of the balance rounds down to nothing.
    Nothing { balance: U256 },
    /// The share overflows (unreachable for shares of at most 10⁴ basis points).
    Overflow,
    /// The Uniswap fee tier does not fit `uint24`.
    FeeTier(u32),
}

impl SpendRefusal {
    fn into_error(self) -> ForkProofError {
        ForkProofError::AssertionFailed {
            detail: format!("funding leg refused: {self}"),
        }
    }
}

impl fmt::Display for SpendRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroSpend => f.write_str("it spends nothing"),
            Self::AboveBalance { amount, balance } => {
                write!(f, "it spends {amount} but the holder has {balance}")
            }
            Self::Nothing { balance } => write!(f, "its share of {balance} is nothing"),
            Self::Overflow => f.write_str("its share overflows"),
            Self::FeeTier(fee) => write!(f, "Uniswap v3 fee tier {fee} does not fit uint24"),
        }
    }
}

/// `⌊value · share / 10⁴⌋` without an intermediate overflow for any `value`: the quotient and
/// the remainder by 10⁴ are scaled apart. `None` only if a product overflows, which a share of
/// at most 10⁴ basis points cannot do (the kernel's `apply_bps_u256` is the same rule; this
/// crate has no `hpm-kernel` dependency, PR-10 defect D6).
fn bps_share(value: U256, share: Bps) -> Option<U256> {
    let denominator = U256::from(Bps::FULL.raw());
    let bps = U256::from(share.raw());
    let quotient = value.checked_div(denominator)?;
    let remainder = value.checked_rem(denominator)?;
    quotient
        .checked_mul(bps)?
        .checked_add(remainder.checked_mul(bps)?.checked_div(denominator)?)
}

/// One way to give a fresh key an asset by signed transactions (design §11.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the funding paths of design §11.3; a new path is a new proof dependency"
)]
pub enum FundingLeg {
    /// A signed transfer of `wei` from anvil dev account #0.
    Native {
        /// Wei sent.
        wei: U256,
    },
    /// `SwapRouter02.exactInputSingle` of `amount` of `token_in` into `token_out` through the
    /// pool of fee tier `fee`. A WETH9 input is paid with native value.
    UniswapV3ExactIn {
        /// The router row ([`base::SWAP_ROUTER02`]).
        router: &'static PinnedContract,
        /// The input token.
        token_in: &'static PinnedContract,
        /// The output token.
        token_out: &'static PinnedContract,
        /// Pool fee tier in hundredths of a basis point (`uint24`).
        fee: u32,
        /// Exact input amount.
        amount: U256,
        /// Least output accepted, enforced by the router and checked on the balance.
        min_out: U256,
    },
    /// A Metarouter `CL_SWAP_EXACT_IN` of `token_in` through `pool` into `token_out`, paid by the
    /// holder (`payerIsUser`) under an exact approval.
    MetarouterExactIn {
        /// The router row ([`base::METAROUTER`]).
        router: &'static PinnedContract,
        /// The CL pool row.
        pool: &'static PinnedContract,
        /// The input token.
        token_in: &'static PinnedContract,
        /// The output token.
        token_out: &'static PinnedContract,
        /// How much of the input to spend.
        amount: Spend,
        /// Least output accepted, enforced by the router and checked on the balance.
        min_out: U256,
    },
}

impl FundingLeg {
    /// What this leg sends: a native transfer or one swap.
    const fn plan(self) -> LegPlan {
        match self {
            Self::Native { wei } => LegPlan::Native(wei),
            Self::UniswapV3ExactIn {
                router,
                token_in,
                token_out,
                fee,
                amount,
                min_out,
            } => LegPlan::Swap(SwapLeg::Uniswap {
                router,
                token_in,
                token_out,
                fee,
                amount,
                min_out,
            }),
            Self::MetarouterExactIn {
                router,
                pool,
                token_in,
                token_out,
                amount,
                min_out,
            } => LegPlan::Swap(SwapLeg::Metarouter {
                router,
                pool,
                token_in,
                token_out,
                spend: amount,
                min_out,
            }),
        }
    }

    /// The refusal this leg earns before any leg runs: a zero spend or an invalid fee tier.
    fn refusal(self) -> Option<SpendRefusal> {
        match self {
            Self::Native { wei } => wei.is_zero().then_some(SpendRefusal::ZeroSpend),
            Self::UniswapV3ExactIn { fee, amount, .. } => match U24::try_from(fee) {
                Err(_) => Some(SpendRefusal::FeeTier(fee)),
                Ok(_) => Spend::Exact(amount).refusal(),
            },
            Self::MetarouterExactIn { amount, .. } => amount.refusal(),
        }
    }
}

/// What one funding leg delivered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LegReceipt {
    /// The asset received.
    pub asset: AssetId,
    /// The holder's balance increase of `asset` (at least the leg's minimum output).
    pub received: U256,
    /// The transaction that delivered it.
    pub tx_hash: B256,
    /// Gas that transaction used.
    pub gas_used: u64,
}

/// A fresh key after [`fund`]: its address and what each leg delivered, in leg order.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FundedAccount {
    /// The funded key's address.
    pub address: Address,
    /// One receipt per leg.
    pub legs: Vec<LegReceipt>,
}

impl FundedAccount {
    /// Everything the legs delivered of `asset`. `None` on overflow.
    #[must_use]
    pub fn received(&self, asset: AssetId) -> Option<U256> {
        self.legs
            .iter()
            .filter(|leg| leg.asset == asset)
            .try_fold(U256::ZERO, |sum, leg| sum.checked_add(leg.received))
    }
}

/// Funds `holder` leg by leg with real signed transactions (design §11.3).
///
/// The holder passes the dev-account rule in its role first ([`admit_account`]): runtime
/// broadcasts do not pass through the harness, so every party a proof funds is admitted here.
/// Every leg is checked before the first one runs, so a malformed leg costs no transaction.
///
/// # Errors
///
/// Returns [`ForkProofError::AccountRefused`] for a dev account, [`ForkProofError::AssertionFailed`]
/// when the harness is not a Base fork (every [`PinnedContract`] row is a Base row), a leg spends
/// nothing or names a fee tier wider than `uint24`, a pinned contract's code differs from its
/// pin, a transaction reverts, a leg delivers less than its minimum output, or an allowance is
/// left behind, and RPC or signing errors as they come.
pub async fn fund(
    harness: &EphemeralAnvilHarness,
    holder: &FreshKey,
    legs: &[FundingLeg],
) -> Result<FundedAccount, ForkProofError> {
    admit_account(holder.address(), holder.role())?;
    if harness.chain() != Chain::Base {
        return Err(ForkProofError::AssertionFailed {
            detail: format!(
                "funding legs are pinned to Base rows; the harness runs {:?}",
                harness.chain()
            ),
        });
    }
    if let Some(refusal) = legs.iter().find_map(|leg| leg.refusal()) {
        return Err(refusal.into_error());
    }
    let mut receipts = Vec::with_capacity(legs.len());
    for leg in legs {
        let receipt = match leg.plan() {
            LegPlan::Native(wei) => fund_native(harness, holder, wei).await?,
            LegPlan::Swap(swap) => swap_leg(harness, holder, swap).await?,
        };
        tracing::info!(
            holder = %holder.address(),
            asset = %receipt.asset,
            received = %receipt.received,
            tx = %receipt.tx_hash,
            "funding leg delivered"
        );
        receipts.push(receipt);
    }
    Ok(FundedAccount {
        address: holder.address(),
        legs: receipts,
    })
}
/// A native transfer from dev #0; the holder pays no gas for it, so its balance must grow by
/// exactly `wei`.
async fn fund_native(
    harness: &EphemeralAnvilHarness,
    holder: &FreshKey,
    wei: U256,
) -> Result<LegReceipt, ForkProofError> {
    let before = native_balance(harness, holder.address()).await?;
    let receipt = harness
        .fund_native(holder.address(), wei, FUNDING_GAS_LIMIT)
        .await?;
    let after = native_balance(harness, holder.address()).await?;
    let received = after.checked_sub(before).unwrap_or_default();
    if received != wei {
        return Err(ForkProofError::AssertionFailed {
            detail: format!("native funding of {wei} wei moved the balance by {received}"),
        });
    }
    Ok(LegReceipt {
        asset: AssetId::native(harness.chain()),
        received,
        tx_hash: receipt.transaction_hash,
        gas_used: receipt.gas_used,
    })
}

/// What a funding leg sends.
#[derive(Clone, Copy, Debug)]
enum LegPlan {
    /// A native transfer of this many wei from dev #0.
    Native(U256),
    /// One swap.
    Swap(SwapLeg),
}

/// A swap leg, built once from its [`FundingLeg`].
#[derive(Clone, Copy, Debug)]
enum SwapLeg {
    /// A Uniswap v3 single-pool exact-input swap.
    Uniswap {
        router: &'static PinnedContract,
        token_in: &'static PinnedContract,
        token_out: &'static PinnedContract,
        fee: u32,
        amount: U256,
        min_out: U256,
    },
    /// A Metarouter exact-input swap through one pinned CL pool.
    Metarouter {
        router: &'static PinnedContract,
        pool: &'static PinnedContract,
        token_in: &'static PinnedContract,
        token_out: &'static PinnedContract,
        spend: Spend,
        min_out: U256,
    },
}

/// How the holder pays a swap's input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Payment {
    /// As native value the router wraps (a WETH9 input of `SwapRouter02`).
    Native(U256),
    /// From the holder's tokens under an exact approval to the router.
    Approval(U256),
}

impl Payment {
    /// The input amount.
    const fn amount(self) -> U256 {
        match self {
            Self::Native(amount) | Self::Approval(amount) => amount,
        }
    }

    /// The native value the swap carries.
    const fn value(self) -> U256 {
        match self {
            Self::Native(amount) => amount,
            Self::Approval(_) => U256::ZERO,
        }
    }
}

impl SwapLeg {
    const fn router(self) -> &'static PinnedContract {
        match self {
            Self::Uniswap { router, .. } | Self::Metarouter { router, .. } => router,
        }
    }

    const fn token_in(self) -> &'static PinnedContract {
        match self {
            Self::Uniswap { token_in, .. } | Self::Metarouter { token_in, .. } => token_in,
        }
    }

    const fn token_out(self) -> &'static PinnedContract {
        match self {
            Self::Uniswap { token_out, .. } | Self::Metarouter { token_out, .. } => token_out,
        }
    }

    const fn min_out(self) -> U256 {
        match self {
            Self::Uniswap { min_out, .. } | Self::Metarouter { min_out, .. } => min_out,
        }
    }

    /// Every pinned contract the swap touches, checked live before it runs.
    const fn pins(self) -> SwapPins {
        match self {
            Self::Uniswap {
                router,
                token_in,
                token_out,
                ..
            } => SwapPins {
                entries: [router, token_in, token_out, router],
                len: 3,
            },
            Self::Metarouter {
                router,
                pool,
                token_in,
                token_out,
                ..
            } => SwapPins {
                entries: [router, token_in, token_out, pool],
                len: 4,
            },
        }
    }

    /// How the holder pays out of its `balance_in` of the input token: a WETH9 input of
    /// `SwapRouter02` is native value, everything else an exact approval.
    fn payment(self, balance_in: U256) -> Result<Payment, SpendRefusal> {
        match self {
            Self::Uniswap {
                token_in, amount, ..
            } if token_in.address == base::WETH9.address => Ok(Payment::Native(amount)),
            Self::Uniswap { amount, .. } => Ok(Payment::Approval(amount)),
            Self::Metarouter { spend, .. } => spend.amount_of(balance_in).map(Payment::Approval),
        }
    }

    /// The router calldata swapping `amount` to `recipient` by `deadline`.
    fn calldata(
        self,
        amount: U256,
        recipient: Address,
        deadline: u64,
    ) -> Result<Bytes, SpendRefusal> {
        match self {
            Self::Uniswap {
                token_in,
                token_out,
                fee,
                min_out,
                ..
            } => exact_input_single_call(token_in, token_out, fee, amount, min_out, recipient),
            Self::Metarouter {
                pool,
                token_in,
                min_out,
                ..
            } => Ok(metarouter_execute_call(
                &[CL_SWAP_EXACT_IN],
                vec![swap_exact_in_input(
                    vec![pool.address],
                    token_in.address,
                    amount,
                    min_out,
                    recipient,
                )],
                deadline,
            )),
        }
    }
}

/// Stack-allocated slice of pinned contracts checked live before a [`SwapLeg`] runs.
#[derive(Clone, Copy, Debug)]
struct SwapPins {
    entries: [&'static PinnedContract; 4],
    len: usize,
}

impl SwapPins {
    const fn as_slice(&self) -> &[&'static PinnedContract] {
        match self.entries.split_at_checked(self.len) {
            Some((used, _)) => used,
            None => &self.entries,
        }
    }
}

impl std::ops::Deref for SwapPins {
    type Target = [&'static PinnedContract];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

/// Runs one swap leg: pins checked, exact approval when the holder pays in tokens, the swap, the
/// output and the allowance read back.
async fn swap_leg(
    harness: &EphemeralAnvilHarness,
    holder: &FreshKey,
    swap: SwapLeg,
) -> Result<LegReceipt, ForkProofError> {
    let head = harness.latest_header().await?;
    let pins = swap.pins();
    let (router, token_in, token_out) = (swap.router(), swap.token_in(), swap.token_out());
    let me = holder.address();
    let (pins_res, out_before_res, balance_in_res) = tokio::join!(
        PinnedContract::check_all_live_at(&pins, harness, &head),
        harness.query_erc20_balance(&head, token_out.address, me),
        harness.query_erc20_balance(&head, token_in.address, me),
    );
    pins_res?;
    let out_before = out_before_res?;
    let balance_in = balance_in_res?;
    let payment = swap.payment(balance_in).map_err(SpendRefusal::into_error)?;
    if let Payment::Approval(amount) = payment {
        let approve = approveCall {
            spender: router.address,
            amount,
        };
        harness
            .send_ok(
                holder.signer(),
                token_in.address,
                Bytes::from(approve.abi_encode()),
                U256::ZERO,
            )
            .await?;
    }
    let deadline = head.timestamp.saturating_add(SWAP_DEADLINE_SECS);
    let input = swap
        .calldata(payment.amount(), me, deadline)
        .map_err(SpendRefusal::into_error)?;
    let receipt = harness
        .send_ok(holder.signer(), router.address, input, payment.value())
        .await?;
    let after = harness.latest_header().await?;
    let (out_after_res, allowance_res) = if matches!(payment, Payment::Approval(_)) {
        tokio::join!(
            harness.query_erc20_balance(&after, token_out.address, me),
            require_no_allowance(harness, &after, token_in, me, router),
        )
    } else {
        (
            harness
                .query_erc20_balance(&after, token_out.address, me)
                .await,
            Ok(()),
        )
    };
    let received = out_after_res?.checked_sub(out_before).unwrap_or_default();
    require_at_least(token_out.name, received, swap.min_out())?;
    allowance_res?;
    Ok(LegReceipt {
        asset: AssetId::erc20(harness.chain(), token_out.address),
        received,
        tx_hash: receipt.transaction_hash,
        gas_used: receipt.gas_used,
    })
}

/// The holder's native balance at the head.
async fn native_balance(
    harness: &EphemeralAnvilHarness,
    account: Address,
) -> Result<U256, ForkProofError> {
    let head = harness.latest_header().await?;
    Ok(harness.erpc().get_balance_pinned(&head, account).await?)
}

/// A leg must deliver at least its minimum output, and something.
fn require_at_least(what: &str, received: U256, min_out: U256) -> Result<(), ForkProofError> {
    if received >= min_out && !received.is_zero() {
        Ok(())
    } else {
        Err(ForkProofError::AssertionFailed {
            detail: format!("funding delivered {received} of {what}, below its minimum {min_out}"),
        })
    }
}

/// An exact approval is used up by the swap; any allowance left is a failed leg.
async fn require_no_allowance(
    harness: &EphemeralAnvilHarness,
    head: &SnapshotHeader,
    token: &PinnedContract,
    owner: Address,
    spender: &PinnedContract,
) -> Result<(), ForkProofError> {
    let left = harness
        .query_erc20_allowance(head, token.address, owner, spender.address)
        .await?;
    if left.is_zero() {
        Ok(())
    } else {
        Err(ForkProofError::AssertionFailed {
            detail: format!(
                "funding left an allowance of {left} {} to {}",
                token.name, spender.name
            ),
        })
    }
}

/// `exactInputSingle` calldata swapping `amount` of `token_in` into `token_out` through the fee
/// tier `fee`, paying `recipient` at least `min_out`.
fn exact_input_single_call(
    token_in: &PinnedContract,
    token_out: &PinnedContract,
    fee: u32,
    amount: U256,
    min_out: U256,
    recipient: Address,
) -> Result<Bytes, SpendRefusal> {
    let fee = U24::try_from(fee).map_err(|_| SpendRefusal::FeeTier(fee))?;
    Ok(Bytes::from(
        exactInputSingleCall {
            params: ExactInputSingleParams {
                tokenIn: token_in.address,
                tokenOut: token_out.address,
                fee,
                recipient,
                amountIn: amount,
                amountOutMinimum: min_out,
                sqrtPriceLimitX96: U160::ZERO,
            },
        }
        .abi_encode(),
    ))
}

/// The input of one exact-input swap command (`CL_SWAP_EXACT_IN` or `V2_SWAP_EXACT_IN`) through
/// `pools`, paid by the caller under an exact approval, `abi.encode`d as the router decodes it.
#[must_use]
pub fn swap_exact_in_input(
    pools: Vec<Address>,
    token_in: Address,
    amount: U256,
    min_out: U256,
    recipient: Address,
) -> Bytes {
    Bytes::from(
        SwapExactInParams {
            pools,
            tokenIn: token_in,
            amountIn: BalanceSpend {
                mode: SPEND_EXACT,
                value: amount,
            },
            payerIsUser: true,
            minAmountOut: min_out,
            recipient,
        }
        .abi_encode(),
    )
}

/// The input of a `BALANCE_CHECK` command: `owner` must hold at least `min_balance` of `asset`
/// (asset zero is native ETH).
#[must_use]
pub fn balance_check_input(asset: Address, owner: Address, min_balance: U256) -> Bytes {
    Bytes::from(
        BalanceCheckParams {
            asset,
            owner,
            minBalance: min_balance,
        }
        .abi_encode(),
    )
}

/// Metarouter `execute(commands, inputs, deadline)` calldata, one command byte per input.
#[must_use]
pub fn metarouter_execute_call(commands: &[u8], inputs: Vec<Bytes>, deadline: u64) -> Bytes {
    Bytes::from(
        executeCall {
            commands: Bytes::copy_from_slice(commands),
            inputs,
            deadline: U256::from(deadline),
        }
        .abi_encode(),
    )
}

#[cfg(test)]
mod tests {
    use alloy_primitives::address;

    use super::*;
    use crate::abi::BALANCE_CHECK;
    use crate::node::AnvilLaunchConfig;
    use crate::pins::ForkScenario;

    const RECIPIENT: Address = address!("0x1111111111111111111111111111111111111111");

    /// `cast abi-encode "f((address[],address,(uint8,uint256),bool,uint256,address))"` of a
    /// 100 USDC exact-input swap through the AERO / USDC pool, minimum 1, to [`RECIPIENT`]; the
    /// encoding the DS-0 spike sent.
    const SWAP_INPUT_GOLDEN: &str = "0x000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000e0000000000000000000000000833589fcd6edb6e08f4c7c32d4f71b54bda0291300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000005f5e1000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000100000000000000000000000011111111111111111111111111111111111111110000000000000000000000000000000000000000000000000000000000000001000000000000000000000000422df9aa896e883c9cdcbad309c0785b7364a1cf";

    /// `cast calldata "execute(bytes,bytes[],uint256)" 0x000e "[0x1234,0xabcd]" 1796030935`.
    const EXECUTE_GOLDEN: &str = "0x3593564c000000000000000000000000000000000000000000000000000000000000006000000000000000000000000000000000000000000000000000000000000000a0000000000000000000000000000000000000000000000000000000006b0d41d70000000000000000000000000000000000000000000000000000000000000002000e000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000000000000000000080000000000000000000000000000000000000000000000000000000000000000212340000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002abcd000000000000000000000000000000000000000000000000000000000000";

    /// `cast calldata "exactInputSingle((…))"` of 1 WETH into USDC at fee 500, minimum 7.
    const EXACT_INPUT_SINGLE_GOLDEN: &str = "0x04e45aaf0000000000000000000000004200000000000000000000000000000000000006000000000000000000000000833589fcd6edb6e08f4c7c32d4f71b54bda0291300000000000000000000000000000000000000000000000000000000000001f400000000000000000000000011111111111111111111111111111111111111110000000000000000000000000000000000000000000000000de0b6b3a764000000000000000000000000000000000000000000000000000000000000000000070000000000000000000000000000000000000000000000000000000000000000";

    /// `cast abi-encode "f(address,address,uint256)" <AERO> <RECIPIENT> 42`.
    const BALANCE_CHECK_GOLDEN: &str = "0x0000000000000000000000003f5bf3edac59d650d8fdf9657a71f2f904a3a4ee0000000000000000000000001111111111111111111111111111111111111111000000000000000000000000000000000000000000000000000000000000002a";

    #[test]
    fn funding_swap_input_matches_the_spike_encoding() {
        let input = swap_exact_in_input(
            vec![base::AERO_USDC_CL_POOL.address],
            base::USDC.address,
            U256::from(100_000_000_u64),
            U256::from(1_u8),
            RECIPIENT,
        );
        assert_eq!(input.to_string(), SWAP_INPUT_GOLDEN);
    }

    #[test]
    fn funding_metarouter_execute_matches_cast() {
        let call = metarouter_execute_call(
            &[CL_SWAP_EXACT_IN, BALANCE_CHECK],
            vec![Bytes::from(vec![0x12, 0x34]), Bytes::from(vec![0xab, 0xcd])],
            1_796_030_935,
        );
        assert_eq!(call.to_string(), EXECUTE_GOLDEN);
    }

    #[test]
    fn funding_exact_input_single_matches_cast() {
        let call = exact_input_single_call(
            &base::WETH9,
            &base::USDC,
            500,
            U256::from(1_000_000_000_000_000_000_u128),
            U256::from(7_u8),
            RECIPIENT,
        )
        .unwrap();
        assert_eq!(call.to_string(), EXACT_INPUT_SINGLE_GOLDEN);
    }

    fn bps(raw: u32) -> Bps {
        Bps::new(raw).unwrap()
    }

    fn uniswap(fee: u32, amount: U256) -> FundingLeg {
        FundingLeg::UniswapV3ExactIn {
            router: &base::SWAP_ROUTER02,
            token_in: &base::WETH9,
            token_out: &base::USDC,
            fee,
            amount,
            min_out: U256::ZERO,
        }
    }

    fn metarouter(amount: Spend) -> FundingLeg {
        FundingLeg::MetarouterExactIn {
            router: &base::METAROUTER,
            pool: &base::AERO_USDC_CL_POOL,
            token_in: &base::USDC,
            token_out: &base::AERO,
            amount,
            min_out: U256::ZERO,
        }
    }

    /// Malformed legs are refused before any leg runs, by which refusal.
    #[test]
    fn funding_legs_are_checked_before_any_transaction() {
        assert_eq!(uniswap(500, U256::from(1_u8)).refusal(), None);
        assert_eq!(
            uniswap(1 << 24, U256::from(1_u8)).refusal(),
            Some(SpendRefusal::FeeTier(1 << 24)),
            "a fee tier wider than uint24"
        );
        assert_eq!(
            uniswap(500, U256::ZERO).refusal(),
            Some(SpendRefusal::ZeroSpend)
        );
        assert_eq!(
            metarouter(Spend::Share(Bps::ZERO)).refusal(),
            Some(SpendRefusal::ZeroSpend)
        );
        assert_eq!(
            metarouter(Spend::Exact(U256::ZERO)).refusal(),
            Some(SpendRefusal::ZeroSpend)
        );
        assert_eq!(metarouter(Spend::Share(bps(1))).refusal(), None);
        assert_eq!(
            FundingLeg::Native { wei: U256::ZERO }.refusal(),
            Some(SpendRefusal::ZeroSpend)
        );
    }

    /// A WETH9 input of `SwapRouter02` is paid natively, anything else under an exact approval.
    #[test]
    fn funding_payment_is_stated_per_leg() {
        let wrap = |leg: FundingLeg| {
            match leg.plan() {
                LegPlan::Swap(swap) => Some(swap),
                LegPlan::Native(_) => None,
            }
            .expect("a swap leg")
        };
        let amount = U256::from(9_u8);
        assert_eq!(
            wrap(uniswap(500, amount)).payment(U256::ZERO),
            Ok(Payment::Native(amount))
        );
        let usdc_in = FundingLeg::UniswapV3ExactIn {
            router: &base::SWAP_ROUTER02,
            token_in: &base::USDC,
            token_out: &base::WETH9,
            fee: 500,
            amount,
            min_out: U256::ZERO,
        };
        assert_eq!(
            wrap(usdc_in).payment(U256::ZERO),
            Ok(Payment::Approval(amount))
        );
        assert_eq!(
            wrap(metarouter(Spend::Share(bps(5_000)))).payment(U256::from(20_u8)),
            Ok(Payment::Approval(U256::from(10_u8)))
        );
        assert_eq!(Payment::Native(amount).value(), amount);
        assert_eq!(Payment::Approval(amount).value(), U256::ZERO);
        assert_eq!(
            wrap(uniswap(500, amount)).pins().as_slice(),
            [&base::SWAP_ROUTER02, &base::WETH9, &base::USDC],
            "a Uniswap leg checks router, input and output"
        );
        assert_eq!(
            wrap(metarouter(Spend::Share(bps(1)))).pins().as_slice(),
            [
                &base::METAROUTER,
                &base::USDC,
                &base::AERO,
                &base::AERO_USDC_CL_POOL,
            ],
            "a Metarouter leg checks router, input, output and pool"
        );
    }

    #[test]
    fn funding_balance_check_matches_cast() {
        let input = balance_check_input(base::AERO.address, RECIPIENT, U256::from(42_u8));
        assert_eq!(input.to_string(), BALANCE_CHECK_GOLDEN);
    }

    #[test]
    fn funding_spend_takes_a_floor_share_of_the_balance() {
        let balance = U256::from(1_000_003_u64);
        assert_eq!(
            Spend::Share(Bps::FULL).amount(balance).unwrap(),
            balance,
            "all of it"
        );
        assert_eq!(
            Spend::Share(bps(5_000)).amount(balance).unwrap(),
            U256::from(500_001_u64),
            "half, rounded down"
        );
        assert_eq!(
            Spend::Share(bps(1)).amount(balance).unwrap(),
            U256::from(100_u64)
        );
        assert_eq!(
            bps_share(U256::MAX, Bps::FULL),
            Some(U256::MAX),
            "no overflow at the top"
        );
        assert_eq!(
            bps_share(U256::MAX, bps(5_000)),
            Some(U256::MAX / U256::from(2_u8)),
            "floor of half of the maximum"
        );
        assert_eq!(
            Spend::Exact(U256::from(7_u8)).amount(balance).unwrap(),
            U256::from(7_u8)
        );
    }

    #[test]
    fn funding_spend_refuses_nothing_and_too_much() {
        let balance = U256::from(9_999_u64);
        assert_eq!(
            Spend::Share(bps(1)).amount_of(balance),
            Err(SpendRefusal::Nothing { balance }),
            "a share that rounds to nothing"
        );
        assert_eq!(
            Spend::Share(Bps::ZERO).amount_of(balance),
            Err(SpendRefusal::Nothing { balance })
        );
        assert_eq!(
            Spend::Exact(U256::from(10_000_u64)).amount_of(balance),
            Err(SpendRefusal::AboveBalance {
                amount: U256::from(10_000_u64),
                balance
            })
        );
        assert!(matches!(
            Spend::Exact(U256::ZERO).amount(balance),
            Err(ForkProofError::AssertionFailed { .. })
        ));
    }

    #[test]
    fn funding_minimum_output_is_enforced() {
        assert!(require_at_least("USDC", U256::from(5_u8), U256::from(5_u8)).is_ok());
        assert!(require_at_least("USDC", U256::from(4_u8), U256::from(5_u8)).is_err());
        assert!(
            require_at_least("USDC", U256::ZERO, U256::ZERO).is_err(),
            "a leg that delivers nothing fails even without a minimum"
        );
    }

    #[test]
    fn funding_fresh_keys_are_admitted_in_their_role_and_never_fund() {
        for role in [
            ProofRole::Holder,
            ProofRole::Owner,
            ProofRole::Submitter,
            ProofRole::Trader,
            ProofRole::Recipient,
            ProofRole::Deployer,
        ] {
            let key = FreshKey::generate(role).unwrap();
            assert_eq!(key.role(), role);
            assert_eq!(key.address(), key.signer().address());
            assert!(admit_account(key.address(), role).is_ok());
        }
        assert!(matches!(
            FreshKey::generate(ProofRole::Funder),
            Err(ForkProofError::AccountRefused {
                role: ProofRole::Funder,
                ..
            })
        ));
    }

    #[test]
    fn funding_received_sums_per_asset() {
        let usdc = AssetId::erc20(Chain::Base, base::USDC.address);
        let leg = |asset, received: u64| LegReceipt {
            asset,
            received: U256::from(received),
            tx_hash: B256::ZERO,
            gas_used: 0,
        };
        let funded = FundedAccount {
            address: RECIPIENT,
            legs: vec![
                leg(usdc, 5),
                leg(AssetId::native(Chain::Base), 9),
                leg(usdc, 6),
            ],
        };
        assert_eq!(funded.received(usdc), Some(U256::from(11_u8)));
        assert_eq!(
            funded.received(AssetId::erc20(Chain::Base, base::AERO.address)),
            Some(U256::ZERO)
        );
        let overflow = FundedAccount {
            address: RECIPIENT,
            legs: vec![
                leg(usdc, 1),
                LegReceipt {
                    received: U256::MAX,
                    ..leg(usdc, 0)
                },
            ],
        };
        assert_eq!(overflow.received(usdc), None);
    }

    /// Two whole ether, priced at no more than 4,000 USDC by the leg minimums below.
    const NATIVE_FUNDING: u128 = 2_000_000_000_000_000_000;
    /// Half an ether into USDC.
    const USDC_SPEND_WEI: u128 = 500_000_000_000_000_000;

    /// The live smoke of design §11.3 on the pinned base-anvil fork: a fresh key funded with ETH,
    /// then USDC (`SwapRouter02.exactInputSingle`, fee 500), AERO and the B20 stock token `NVDAc`
    /// (Metarouter `CL_SWAP_EXACT_IN`), each leg at least its minimum and no allowance left.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "live network RPC fork"]
    async fn funding_live_smoke_buys_usdc_aero_and_a_b20_stock() {
        let cfg: AnvilLaunchConfig = ForkScenario::FundingSmoke.launch_config().unwrap();
        let harness = EphemeralAnvilHarness::spawn(cfg).await.unwrap();
        let holder = FreshKey::generate(ProofRole::Holder).unwrap();
        let usdc_min = U256::from(500_000_000_u64);
        let legs = [
            FundingLeg::Native {
                wei: U256::from(NATIVE_FUNDING),
            },
            FundingLeg::UniswapV3ExactIn {
                router: &base::SWAP_ROUTER02,
                token_in: &base::WETH9,
                token_out: &base::USDC,
                fee: 500,
                amount: U256::from(USDC_SPEND_WEI),
                min_out: usdc_min,
            },
            FundingLeg::MetarouterExactIn {
                router: &base::METAROUTER,
                pool: &base::AERO_USDC_CL_POOL,
                token_in: &base::USDC,
                token_out: &base::AERO,
                amount: Spend::Share(bps(5_000)),
                min_out: U256::from(100_000_000_000_000_000_000_u128),
            },
            FundingLeg::MetarouterExactIn {
                router: &base::METAROUTER,
                pool: &base::USDC_NVDAC_CL_POOL,
                token_in: &base::USDC,
                token_out: &base::NVDAC,
                amount: Spend::Share(Bps::FULL),
                min_out: U256::from(100_000_000_u64),
            },
        ];
        let funded = fund(&harness, &holder, &legs).await.unwrap();
        assert_eq!(funded.address, holder.address());
        assert_eq!(funded.legs.len(), legs.len(), "one receipt per leg");
        let head = harness.latest_header().await.unwrap();
        for token in [&base::AERO, &base::NVDAC] {
            let asset = AssetId::erc20(Chain::Base, token.address);
            let balance = harness
                .query_erc20_balance(&head, token.address, holder.address())
                .await
                .unwrap();
            assert_eq!(
                Some(balance),
                funded.received(asset),
                "{} held is what the leg delivered",
                token.name
            );
            println!("funded {balance} {} (8 or 18 decimals)", token.name);
        }
        let usdc_left = harness
            .query_erc20_balance(&head, base::USDC.address, holder.address())
            .await
            .unwrap();
        assert!(usdc_left.is_zero(), "the NVDAc leg spent all the USDC");
        assert!(
            funded.legs.iter().skip(1).all(|leg| leg.gas_used > 21_000),
            "every swap leg ran contract code"
        );
    }
}
