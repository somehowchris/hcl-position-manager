//! Generalized RPC-Only Arbitrary-Wallet Position Discovery (`SPEC-08 §4.2`, `SPEC-05 §6`).
//!
//! Strictly enforces:
//! - 100% general logic for ANY arbitrary EVM wallet address (`ADR-010`: ZERO hardcoded or
//!   special-cased wallet addresses!).
//! - 100% RPC-only via [`hpm_rpc::ErpcClient`] pinned to EIP-1898 `block_hash`
//!   (`requireCanonical: true`) (`ADR-001`).
//! - Honest [`hpm_domain::Known`] availability on every observation — reverted or unavailable
//!   view probes produce [`Known::Unavailable`], NEVER silently zero-filled!

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, U256};
use alloy_rpc_types_eth::Log;
use alloy_sol_types::{SolCall, SolEvent};
use bytes::Bytes;
use hpm_domain::{
    Chain, ChainId, Known, ProtocolArchetype, ProtocolId, UnavailableReason, UnsupportedReason,
    YieldComponentKind,
};
use hpm_protocols::abi::{
    aave_v3 as aave_v3_abi, aave_v4 as aave_v4_abi, beefy_clm as beefy_clm_abi,
    beefy_v7 as beefy_v7_abi, erc20 as erc20_abi, erc721 as erc721_abi, erc4626 as erc4626_abi,
    makina as makina_abi, makina_sm as makina_sm_abi, moonwell as moonwell_abi,
    pendle as pendle_abi, solidly_cl as solidly_cl_abi, solidly_v2 as solidly_v2_abi,
    spectra as spectra_abi, tier2 as tier2_abi, uniswap_v2 as uni_v2_abi, uniswap_v3 as uni_v3_abi,
    uniswap_v4 as uni_v4_abi, weth as weth_abi,
};
use hpm_protocols::discovery::{
    DiscoveryProbeSpec, LogTopicFilterSpec, MulticallProbeCall, OwnerTopicSlot, ProbeKind,
    build_chain_discovery_spec, probe_clmm_position, probe_erc20_balance,
};
use hpm_registry::ContractRegistry;
use hpm_rpc::multicall::getEthBalanceCall;
use hpm_rpc::{
    DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS, ErpcClient, KnownReplies, LogScanRequest, MULTICALL3_ADDRESS,
    MulticallFailurePolicy, MulticallRequest, MulticallResult, RpcError, SnapshotHeader,
    shortest_reply,
};

use crate::abi_ext::{balancer_ext, curve_ng_ext, rewards_ext, univ2_ext};
use crate::error::IndexerError;
use crate::history::canonical_oracle_token_specs;
use crate::store::IndexerStore;

/// Maximum `topics[0]` OR-list entries per `eth_getLogs` wallet scan request so merged owner-slot
/// topic lists stay safely within conservative public RPC topic-filter caps.
const MAX_WALLET_LOG_TOPIC0_OR_LEN: usize = 64;

/// Maximum block span coalesced into a single counterparty `eth_getLogs` swap corroboration query
/// (matches [`DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS`] so unindexed DEX swap queries stay bounded while
/// `get_logs_adaptive` still halves automatically on dense ranges).
const MAX_COUNTERPARTY_SWAP_SPAN_BLOCKS: u64 = DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS;

/// Maximum distinct counterparty emitter addresses grouped into one coalesced `eth_getLogs`
/// `address` array query during counterparty DEX swap corroboration.
const MAX_COUNTERPARTY_ADDRESSES_PER_BATCH: usize = 64;

/// Economic direction of a wallet-scoped protocol event log.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 3-way cashflow/interaction direction ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InteractionDirection {
    /// Tokens or shares entering the wallet / supplied into protocol custody.
    Inflow,
    /// Tokens or shares leaving the wallet / withdrawn or repaid.
    Outflow,
    /// Protocol state event without direct directional cashflow classification.
    Neutral,
}

/// Normalized chronological event log involving an arbitrary queried wallet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredInteraction {
    /// Block height where the event was emitted.
    pub block_number: u64,
    /// Transaction hash containing the event (`B256::ZERO` if omitted by node).
    pub tx_hash: B256,
    /// Transaction index inside the block.
    pub tx_index: u64,
    /// Canonical log index inside the block.
    pub log_index: u64,
    /// Contract address that emitted the log.
    pub emitter: Address,
    /// Associated protocol family.
    pub protocol: ProtocolId,
    /// Static canonical event label (e.g. `"ERC20.Transfer"`, `"AaveV3.Supply"`).
    pub event_name: &'static str,
    /// Economic direction relative to the queried wallet.
    pub direction: InteractionDirection,
    /// Relevant token/reserve asset address (defaults to `emitter`).
    pub asset: Address,
    /// Raw token/asset amount decoded from the log (`U256::ZERO` for pure NFT events).
    pub amount: U256,
    /// Optional ERC-721 token ID (for CLMM NFPM `Transfer` events).
    pub token_id: Option<U256>,
}

impl DiscoveredInteraction {
    fn is_contract_touch(&self) -> bool {
        self.token_id.is_none() && !is_dex_swap_event_name(self.event_name)
    }
}

/// Classification of a reconstructed wallet position.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed taxonomy of discovered onchain wallet position archetypes"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveredPositionKind {
    /// Fungible ERC-20 balance (including WETH, LSTs, and protocol receipt tokens).
    TokenBalance,
    /// ERC-4626 or auto-compounding vault share position (with PPS / valuation rate).
    VaultShares,
    /// Concentrated-liquidity ERC-721 NFT position (`UniV3` / `AeroCL` Slipstream).
    ClmmNft,
    /// Lending pool account summary (`AaveV2` / `AaveV3` / `AaveV4` / `Moonwell`).
    LendingAccount,
    /// Individual lending market supply/borrow/mToken position.
    LendingMarket,
    /// Solidly / Velodrome / Aerodrome gauge staked position + claimable rewards.
    StakedGauge,
    /// Yield tokenization market / Principal Token (`Pendle` / `Spectra`).
    YieldToken,
    /// `Makina` Machine vault or `SecurityModule` staked share position.
    MakinaVault,
    /// `Morpho Blue` isolated lending market position.
    MorphoMarket,
}

/// Activity status of a discovered wallet position at the pinned snapshot block.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 3-state position activity classification avoiding bool flags"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PositionActivityStatus {
    /// Non-zero balance, liquidity, collateral, debt, or claimable reward observed.
    Active,
    /// Wallet interacted with this contract historically, but current balance/liquidity is `0`.
    HistoricalClosed,
    /// Onchain probe reverted or archive state was unavailable — status cannot be assumed zero!
    Unverified,
}

/// Decoded CLMM NFPM position detail (`UniV3` or `AeroCL` Slipstream).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClmmPositionObservation {
    /// NFT `tokenId`.
    pub token_id: U256,
    /// Token 0 address.
    pub token0: Address,
    /// Token 1 address.
    pub token1: Address,
    /// Lower tick bound.
    pub tick_lower: i32,
    /// Upper tick bound.
    pub tick_upper: i32,
    /// Active position liquidity `L`.
    pub liquidity: u128,
    /// Uncollected token0 fees owed.
    pub tokens_owed0: u128,
    /// Uncollected token1 fees owed.
    pub tokens_owed1: u128,
}

/// Decoded lending account health & collateral/debt summary (`AaveV2`/`AaveV3`/`AaveV4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LendingAccountObservation {
    /// Total collateral value in protocol base oracle units.
    pub total_collateral_base: U256,
    /// Total debt value in protocol base oracle units.
    pub total_debt_base: U256,
    /// Available remaining borrow capacity (`U256::ZERO` if not reported).
    pub available_borrows_base: U256,
    /// Health factor scaled by `1e18` (`U256::MAX` when debt is zero).
    pub health_factor_wad: U256,
}

/// Single reconstructed active or historical position for an arbitrary wallet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredPosition {
    /// Owning protocol family.
    pub protocol: ProtocolId,
    /// Target contract address (token, vault, gauge, NFPM, lending pool, market).
    pub contract: Address,
    /// Position archetype.
    pub kind: DiscoveredPositionKind,
    /// Whether active, historically closed, or unverified due to reverted probe.
    pub status: PositionActivityStatus,
    /// Primary token/share/collateral quantity observed at the pinned block (`Known::Unavailable`
    /// if the view call reverted — NEVER fabricated as zero!).
    pub balance_or_shares: Known<U256>,
    /// Optional debt balance observed at the pinned block.
    pub debt_amount: Option<Known<U256>>,
    /// Optional accrued/claimable incentive reward amount.
    pub claimable_rewards: Option<Known<U256>>,
    /// Optional share-to-underlying exchange rate scaled by `1e18` (`ERC-4626`, `Beefy`,
    /// `wstETH`, `Moonwell`, `Curve`, `Spectra`).
    pub exchange_rate_e18: Option<Known<U256>>,
    /// Optional CLMM NFT position breakdown.
    pub clmm_detail: Option<Known<ClmmPositionObservation>>,
    /// Optional lending account summary.
    pub lending_detail: Option<Known<LendingAccountObservation>>,
    /// Yield/accounting attribution bucket.
    pub yield_tag: YieldComponentKind,
    /// Earliest block where this contract appeared in the scanned log range, if any.
    pub first_seen_block: Option<u64>,
    /// Latest block where this contract appeared in the scanned log range, if any.
    pub last_seen_block: Option<u64>,
}

/// Input parameters for generalized arbitrary-wallet position discovery (`SPEC-08 §4.2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletDiscoveryRequest {
    /// Target EVM chain.
    pub chain: Chain,
    /// Arbitrary wallet address to inspect (must be non-zero).
    pub owner: Address,
    /// Inclusive starting block for `eth_getLogs` footprint scan.
    pub from_block: u64,
    /// Inclusive ending block for `eth_getLogs` footprint scan.
    pub to_block: u64,
    /// Optional already-pinned [`SnapshotHeader`] (defaults to fetching `to_block`).
    pub snapshot_header: Option<SnapshotHeader>,
    /// Optional protocol filter (empty = all protocols deployed on `chain`).
    pub protocols: Vec<ProtocolId>,
    /// Initial `eth_getLogs` chunk size in blocks.
    pub initial_log_chunk_size: u64,
    /// Optional additional ERC-20 / receipt contracts to probe alongside manifest + log footprint.
    pub extra_tokens: Vec<Address>,
    /// What to do about balances that no node answered for.
    pub unanswered_balances: UnansweredBalances,
}

/// Treatment of balance probes that stay unanswered after every retry.
///
/// That is a rate budget, failed consensus, a timeout or a dropped connection. A node that lacks
/// the state has answered, and is reported as [`Known::Unavailable`] either way.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed choice between failing and marking"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnansweredBalances {
    /// Report them as [`Known::Unavailable`] ([`UnavailableReason::RpcTimeout`]) and
    /// [`PositionActivityStatus::Unverified`]. For callers that show balances one by one.
    MarkUnavailable,
    /// Fail. For callers that compute totals from the balances.
    Fail,
}

impl WalletDiscoveryRequest {
    /// Creates a generalized discovery request covering ALL deployed protocols on `chain` across
    /// `[from_block, to_block]`.
    #[must_use]
    pub const fn new(chain: Chain, owner: Address, from_block: u64, to_block: u64) -> Self {
        Self {
            chain,
            owner,
            from_block,
            to_block,
            snapshot_header: None,
            protocols: Vec::new(),
            initial_log_chunk_size: DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS,
            extra_tokens: Vec::new(),
            unanswered_balances: UnansweredBalances::MarkUnavailable,
        }
    }
}

/// Result of generalized RPC-only arbitrary-wallet position discovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletDiscoveryReport {
    /// Target chain.
    pub chain: Chain,
    /// Queried wallet address.
    pub owner: Address,
    /// Pinned EIP-1898 snapshot header at which all `Multicall3` probes executed.
    pub header: SnapshotHeader,
    /// Inclusive starting block scanned via `eth_getLogs`.
    pub scanned_from_block: u64,
    /// Inclusive ending block scanned via `eth_getLogs`.
    pub scanned_to_block: u64,
    /// Native gas-token balance at `header` (honest [`Known`] — never silent zero on failure).
    pub native_balance: Known<U256>,
    /// Reconstructed active, historical-closed, and unverified positions sorted deterministically.
    pub positions: Vec<DiscoveredPosition>,
    /// Chronological wallet-scoped interaction events extracted from `eth_getLogs`.
    pub interactions: Vec<DiscoveredInteraction>,
    /// Count of individual `Multicall3` probes that reverted or failed decoding.
    pub failed_probe_count: usize,
}

/// Chronological ERC-721 transfer observation recorded during wallet log scanning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NftTransferRecord {
    pub(crate) block_number: u64,
    pub(crate) nfpm: Address,
    pub(crate) protocol: ProtocolId,
    pub(crate) token_id: U256,
    pub(crate) held_after: bool,
}

/// Counterparty addresses for an `ERC20.Transfer` log used to distinguish external cashflows
/// from internal protocol mint/burn/wrap/deposit/withdraw legs (`M13` / `R2-M6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TransferCounterpartyMeta {
    pub(crate) from: Option<Address>,
    pub(crate) to: Option<Address>,
}

/// Canonical transaction key grouping logs emitted within the same transaction (`R2-M6`).
pub(crate) type TxLogKey = (u64, B256, u64);

/// Computes the canonical transaction grouping key for a [`DiscoveredInteraction`].
#[must_use]
pub(crate) fn interaction_tx_key(inter: &DiscoveredInteraction) -> TxLogKey {
    if inter.tx_hash == B256::ZERO {
        (inter.block_number, B256::ZERO, inter.tx_index)
    } else {
        (inter.block_number, inter.tx_hash, 0)
    }
}

/// Exact expected ERC-20 transfer leg produced by a decoded protocol lifecycle event (`R2-M6`).
///
/// Matched strictly 1:1 against wallet-scoped `ERC20.Transfer` logs in the same transaction by
/// `(direction, token, counterparty, amount)` so genuine external transfers sharing a batch /
/// multicall / NFT transaction are NEVER suppressed!
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProtocolLifecycleLeg {
    /// Expected transfer direction relative to the queried wallet (`Inflow` or `Outflow`).
    pub(crate) direction: InteractionDirection,
    /// Exact ERC-20 token contract when encoded by the protocol event, or `None` when omitted.
    pub(crate) token: Option<Address>,
    /// Expected ERC-20 counterparty (`to` on `Outflow`, `from` on `Inflow`), or `None` when a
    /// protocol moves funds through an unencoded receipt/aToken contract while fixing `token`.
    pub(crate) counterparty: Option<Address>,
    /// Optional alternative counterparty (e.g. intermediating router `sender` or vault contract).
    pub(crate) alt_counterparty: Option<Address>,
    /// Exact raw ERC-20 transfer amount expected for this protocol leg.
    pub(crate) amount: U256,
}

impl ProtocolLifecycleLeg {
    /// Returns `true` iff an `ERC20.Transfer` leg matches this expected protocol lifecycle leg.
    #[must_use]
    pub(crate) fn matches_erc20_transfer(
        self,
        direction: InteractionDirection,
        token: Address,
        counterparty: Option<Address>,
        amount: U256,
    ) -> bool {
        if self.direction != direction || self.amount.is_zero() || self.amount != amount {
            return false;
        }
        if let Some(expected_tok) = self.token
            && expected_tok != token
        {
            return false;
        }
        if let Some(expected_cp) = self.counterparty {
            let matches_primary = counterparty == Some(expected_cp);
            let matches_alt =
                self.alt_counterparty.is_some() && counterparty == self.alt_counterparty;
            if !matches_primary && !matches_alt {
                return false;
            }
        }
        true
    }

    /// Specificity rank so legs constraining both `token` and `counterparty` bind before looser
    /// single-constraint legs during 1:1 matching.
    #[must_use]
    pub(crate) const fn specificity_rank(self) -> u8 {
        match (self.token.is_some(), self.counterparty.is_some()) {
            (true, true) => 2,
            (true, false) | (false, true) => 1,
            (false, false) => 0,
        }
    }
}

/// Exact decoded DEX `Swap` event corroboration within a transaction (`R3-M6` / `R4-M3`).
///
/// An opposing-token transfer pair `(Outflow token_a, Inflow token_b)` is classified as an internal
/// DEX swap ONLY when a decoded DEX `Swap` event (`UniswapV2`/`V3`/`Aerodrome`/`Curve`/`Balancer`)
/// in the same transaction resolves concrete non-zero `(token_in, token_out)` on-chain (ZERO
/// wildcard token matching!) and corroborates exact `(token_in, amount_in, token_out, amount_out)`
/// parity plus recipient/router counterparty consistency.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DexSwapEvidence {
    /// Emitting pool or `Vault` contract.
    pub(crate) emitter: Address,
    /// Primary allowed counterparty for the wallet's `Outflow` leg.
    pub(crate) out_cp_primary: Address,
    /// Optional secondary counterparty for the wallet's `Outflow` leg (e.g. swap router).
    pub(crate) out_cp_alt: Option<Address>,
    /// Primary allowed counterparty for the wallet's `Inflow` leg (bound to decoded `recipient`).
    pub(crate) in_cp_primary: Address,
    /// Optional secondary counterparty for the wallet's `Inflow` leg.
    pub(crate) in_cp_alt: Option<Address>,
    /// Exact input token sent by wallet into the swap (`!= Address::ZERO`, never wildcard).
    pub(crate) token_in: Address,
    /// Exact output token received by wallet from the swap (`!= Address::ZERO`, never wildcard).
    pub(crate) token_out: Address,
    /// Exact `(amount_in_to_pool, amount_out_from_pool)` decoded from the `Swap` event.
    pub(crate) amount_in: U256,
    pub(crate) amount_out: U256,
}

impl DexSwapEvidence {
    /// Returns `true` iff `(out_token, out_cp, out_amount)` + `(in_token, in_cp, in_amount)`
    /// match this swap's exact concrete `(token_in, amount_in, token_out, amount_out)` and
    /// recipient/router counterparties.
    #[must_use]
    pub(crate) fn corroborates_pair(
        self,
        out_token: Address,
        out_cp: Option<Address>,
        out_amount: U256,
        in_token: Address,
        in_cp: Option<Address>,
        in_amount: U256,
    ) -> bool {
        if self.token_in == Address::ZERO
            || self.token_out == Address::ZERO
            || self.token_in == self.token_out
            || self.amount_in.is_zero()
            || self.amount_out.is_zero()
        {
            return false;
        }
        if out_token != self.token_in
            || in_token != self.token_out
            || out_amount != self.amount_in
            || in_amount != self.amount_out
        {
            return false;
        }
        let matches_cp = |cp: Option<Address>, primary: Address, alt: Option<Address>| -> bool {
            let Some(addr) = cp.filter(|&a| a != Address::ZERO) else {
                return false;
            };
            addr == primary || alt == Some(addr)
        };
        matches_cp(out_cp, self.out_cp_primary, self.out_cp_alt)
            && matches_cp(in_cp, self.in_cp_primary, self.in_cp_alt)
    }
}

/// Parameters controlling a pinned wallet log footprint scan.
#[derive(Clone, Copy, Debug)]
pub(crate) struct WalletLogScanBounds {
    pub(crate) pin_header: SnapshotHeader,
    pub(crate) from_block: u64,
    pub(crate) to_block: u64,
    pub(crate) initial_chunk_size: u64,
}

/// Footprint extracted purely from adaptive chunked `eth_getLogs` for an arbitrary wallet.
#[derive(Clone, Debug, Default)]
pub(crate) struct WalletLogFootprint {
    pub(crate) interactions: Vec<DiscoveredInteraction>,
    /// Contracts touched by wallet logs mapped to `(protocol, first_block, last_block)`.
    pub(crate) touched_contracts: BTreeMap<Address, (ProtocolId, u64, u64)>,
    /// Exact number of eligible emitters, when established by the log scan.
    pub(crate) checkpoint_contract_count: Option<usize>,
    /// ERC-721 NFT positions `(nfpm_address, token_id) -> currently_held_by_owner`.
    pub(crate) nft_holdings: BTreeMap<(Address, U256), (ProtocolId, bool, u64, u64)>,
    /// Chronological ERC-721 transfer ledger enabling causal point-in-time slicing at any block.
    pub(crate) nft_transfers: Vec<NftTransferRecord>,
    /// Counterparty addresses keyed by `(block_number, tx_index, log_index)` for `ERC20.Transfer`.
    pub(crate) erc20_transfer_meta: BTreeMap<(u64, u64, u64), TransferCounterpartyMeta>,
    /// Exact expected 1:1 ERC-20 transfer legs decoded from protocol lifecycle events, grouped by
    /// canonical transaction key (`R2-M6` / `R3-M6`).
    pub(crate) protocol_legs: BTreeMap<TxLogKey, Vec<ProtocolLifecycleLeg>>,
    /// Decoded DEX `Swap` event corroborations grouped by canonical transaction key (`R3-M6`).
    pub(crate) dex_swaps: BTreeMap<TxLogKey, Vec<DexSwapEvidence>>,
}

/// The cursor and its backwards-query fallback must see the same history window.
#[derive(Clone, Copy)]
pub(crate) struct CheckpointLedger<'a> {
    pub(crate) interactions: &'a [DiscoveredInteraction],
    transfers: &'a [NftTransferRecord],
    checkpoint_contract_count: Option<usize>,
}

impl<'a> CheckpointLedger<'a> {
    fn ordered(self) -> bool {
        self.interactions.is_sorted_by_key(|i| i.block_number)
            && self.transfers.is_sorted_by_key(|ev| ev.block_number)
    }

    /// Only for the ordered report returned by `split_for_history`.
    pub(crate) fn window(self, from: u64, to: u64) -> Self {
        fn cut<T>(rows: &[T], from: u64, to: u64, block: impl Fn(&T) -> u64) -> &[T] {
            let start = rows.partition_point(|row| block(row) < from);
            let end = rows.partition_point(|row| block(row) <= to);
            rows.get(start..end).unwrap_or_default()
        }
        let interactions = cut(self.interactions, from, to, |i| i.block_number);
        let transfers = cut(self.transfers, from, to, |ev| ev.block_number);
        let mut ledger = Self {
            interactions,
            transfers,
            ..self
        };
        if interactions.len() != self.interactions.len() {
            ledger.checkpoint_contract_count = Some(ledger.at_block(to).touched_contracts.len());
        }
        ledger
    }

    pub(crate) fn checkpoint_footprints(self) -> CheckpointFootprints<'a> {
        CheckpointFootprints {
            source: self,
            ordered: self.ordered(),
            interactions: self.interactions,
            transfers: self.transfers,
            through: 0,
            current: Arc::default(),
        }
    }

    fn at_block(self, max_block: u64) -> WalletLogFootprint {
        let mut result = WalletLogFootprint::default();
        for inter in self.interactions {
            if inter.block_number <= max_block && inter.is_contract_touch() {
                result.observe_contract(inter);
            }
        }
        for ev in self.transfers {
            if ev.block_number <= max_block {
                result.observe_transfer(ev);
            }
        }
        result
    }
}

/// One history attempt's causal probe maps. Both ledgers keep their original order
/// within a block, so the last NFT transfer determines ownership at that height.
pub(crate) struct CheckpointFootprints<'a> {
    source: CheckpointLedger<'a>,
    ordered: bool,
    interactions: &'a [DiscoveredInteraction],
    transfers: &'a [NftTransferRecord],
    through: u64,
    current: Arc<WalletLogFootprint>,
}

/// Consume a prefix without storing a peeked element in the checkpoint cursor.
fn take_if<'a, T>(remaining: &mut &'a [T], accepts: impl FnOnce(&T) -> bool) -> Option<&'a T> {
    let (first, rest) = remaining.split_first()?;
    if !accepts(first) {
        return None;
    }
    *remaining = rest;
    Some(first)
}

impl CheckpointFootprints<'_> {
    /// Copy the two unconsumed slices and share the current maps until a write.
    pub(crate) fn fork(&self) -> Self {
        Self {
            current: Arc::clone(&self.current),
            ..*self
        }
    }

    /// The footprint fingerprint depends only on contract membership and NFT
    /// ownership. After all emitters appear, keep repeat touches pending for
    /// future probes and continue advancing the NFT transfer ledger.
    pub(crate) fn for_fingerprint(&mut self, block: u64) -> Arc<WalletLogFootprint> {
        let complete =
            self.source.checkpoint_contract_count == Some(self.current.touched_contracts.len());
        self.advance(block, (!complete).then_some(block))
    }

    pub(crate) fn at_block(&mut self, block: u64) -> Arc<WalletLogFootprint> {
        self.advance(block, Some(block))
    }

    fn advance(&mut self, block: u64, contract_limit: Option<u64>) -> Arc<WalletLogFootprint> {
        // Keep the forward cursor intact for subsequent checkpoints. A prefix is
        // only causal for ordered ledgers and cannot answer an earlier query.
        if !self.ordered || block < self.through {
            return Arc::new(self.source.at_block(block));
        }

        // Only fork a queued snapshot if probe evidence changes. A new last-seen
        // height matters even when the cache fingerprint stays the same.
        let mut touches = std::iter::from_fn(|| {
            let limit = contract_limit?;
            take_if(&mut self.interactions, |i| i.block_number <= limit)
        })
        .filter(|i| i.is_contract_touch())
        .peekable();
        let mut transfers =
            std::iter::from_fn(|| take_if(&mut self.transfers, |ev| ev.block_number <= block))
                .peekable();
        if touches.peek().is_some() || transfers.peek().is_some() {
            let current = Arc::make_mut(&mut self.current);
            for inter in touches {
                current.observe_contract(inter);
            }
            for ev in transfers {
                current.observe_transfer(ev);
            }
        }
        self.through = block;
        Arc::clone(&self.current)
    }
}

/// A narrow history slice can otherwise retain the entire shared scan's
/// allocation across RPC awaits. Bound any reallocation copy by the rows removed.
fn retain_ledger_rows<T>(rows: &mut Vec<T>, keep: impl FnMut(&T) -> bool) {
    let original = rows.len();
    rows.retain(keep);
    if rows.len() <= original / 2 {
        rows.shrink_to_fit();
    }
}

impl WalletLogFootprint {
    /// After cashflow classification history needs only the two ordered ledgers.
    /// Release the full-range maps before building the first checkpoint.
    pub(crate) fn into_checkpoint_ledger(self) -> Self {
        Self {
            interactions: self.interactions,
            nft_transfers: self.nft_transfers,
            checkpoint_contract_count: self.checkpoint_contract_count,
            ..Self::default()
        }
    }

    pub(crate) fn checkpoint_ledger(&self) -> CheckpointLedger<'_> {
        CheckpointLedger {
            interactions: &self.interactions,
            transfers: &self.nft_transfers,
            checkpoint_contract_count: self.checkpoint_contract_count,
        }
    }

    #[cfg(test)]
    pub(crate) fn checkpoint_footprints(&self) -> CheckpointFootprints<'_> {
        self.checkpoint_ledger().checkpoint_footprints()
    }

    /// A discovery report covering the union can own both ledgers while history
    /// reads a subrange. Keep cashflow evidence on the history side. Its keys
    /// include the block, so rows outside that subrange cannot match.
    pub(crate) fn split_for_history(
        &mut self,
        discovery: std::ops::RangeInclusive<u64>,
        history: std::ops::RangeInclusive<u64>,
    ) -> (Self, bool) {
        let covers = discovery.contains(history.start()) && discovery.contains(history.end());
        if covers
            && self.checkpoint_ledger().ordered()
            && self
                .interactions
                .first()
                .is_none_or(|i| discovery.contains(&i.block_number))
            && self
                .interactions
                .last()
                .is_none_or(|i| discovery.contains(&i.block_number))
            && self
                .nft_transfers
                .first()
                .is_none_or(|i| discovery.contains(&i.block_number))
            && self
                .nft_transfers
                .last()
                .is_none_or(|i| discovery.contains(&i.block_number))
        {
            let mut report = self.at_block(*discovery.end());
            report.interactions = std::mem::take(&mut self.interactions);
            report.nft_transfers = std::mem::take(&mut self.nft_transfers);
            report.checkpoint_contract_count = Some(report.touched_contracts.len());
            return (report, true);
        }
        let report = self.for_discovery_range(*discovery.start(), *discovery.end());
        if discovery.start() < history.start() || discovery.end() > history.end() {
            self.retain_block_range(*history.start(), *history.end());
        }
        (report, false)
    }

    fn observe_contract(&mut self, inter: &DiscoveredInteraction) {
        self.touched_contracts
            .entry(inter.emitter)
            .and_modify(|entry| {
                entry.1 = entry.1.min(inter.block_number);
                entry.2 = entry.2.max(inter.block_number);
            })
            .or_insert((inter.protocol, inter.block_number, inter.block_number));
    }

    fn observe_transfer(&mut self, ev: &NftTransferRecord) {
        self.nft_holdings
            .entry((ev.nfpm, ev.token_id))
            .and_modify(|entry| {
                entry.1 = ev.held_after;
                entry.2 = entry.2.min(ev.block_number);
                entry.3 = entry.3.max(ev.block_number);
            })
            .or_insert((ev.protocol, ev.held_after, ev.block_number, ev.block_number));
    }

    /// Returns a causal point-in-time slice of `touched_contracts` and `nft_holdings` containing
    /// strictly log evidence observed at or before `max_block`.
    pub(crate) fn at_block(&self, max_block: u64) -> Self {
        self.checkpoint_ledger().at_block(max_block)
    }

    /// Filters this footprint in place to retain only events observed within the inclusive block
    /// interval `[from_block, to_block]`, rebuilding `touched_contracts` and `nft_holdings`
    /// causally without allocating duplicate map entries.
    pub(crate) fn retain_block_range(&mut self, from_block: u64, to_block: u64) {
        retain_ledger_rows(&mut self.interactions, |inter| {
            inter.block_number >= from_block && inter.block_number <= to_block
        });
        self.touched_contracts.clear();
        for inter in &self.interactions {
            if inter.token_id.is_some() || is_dex_swap_event_name(inter.event_name) {
                continue;
            }
            self.touched_contracts
                .entry(inter.emitter)
                .and_modify(|entry| {
                    entry.1 = entry.1.min(inter.block_number);
                    entry.2 = entry.2.max(inter.block_number);
                })
                .or_insert((inter.protocol, inter.block_number, inter.block_number));
        }

        self.checkpoint_contract_count = Some(self.touched_contracts.len());

        retain_ledger_rows(&mut self.nft_transfers, |ev| {
            ev.block_number >= from_block && ev.block_number <= to_block
        });
        self.nft_holdings.clear();
        for &ev in &self.nft_transfers {
            self.nft_holdings
                .entry((ev.nfpm, ev.token_id))
                .and_modify(|entry| {
                    entry.1 = ev.held_after;
                    entry.2 = entry.2.min(ev.block_number);
                    entry.3 = entry.3.max(ev.block_number);
                })
                .or_insert((ev.protocol, ev.held_after, ev.block_number, ev.block_number));
        }

        self.erc20_transfer_meta
            .retain(|&(blk, _, _), _| blk >= from_block && blk <= to_block);
        self.protocol_legs
            .retain(|&(blk, _, _), _| blk >= from_block && blk <= to_block);
        self.dex_swaps
            .retain(|&(blk, _, _), _| blk >= from_block && blk <= to_block);
    }

    /// Extracts the discovery-relevant slice (`interactions`, `touched_contracts`, `nft_holdings`,
    /// `nft_transfers`) for `[from_block, to_block]` without duplicating cashflow matching tables.
    pub(crate) fn for_discovery_range(&self, from_block: u64, to_block: u64) -> Self {
        let mut interactions = Vec::new();
        let mut touched_contracts: BTreeMap<Address, (ProtocolId, u64, u64)> = BTreeMap::new();
        for inter in &self.interactions {
            if inter.block_number < from_block || inter.block_number > to_block {
                continue;
            }
            if inter.token_id.is_none() && !is_dex_swap_event_name(inter.event_name) {
                touched_contracts
                    .entry(inter.emitter)
                    .and_modify(|entry| {
                        entry.1 = entry.1.min(inter.block_number);
                        entry.2 = entry.2.max(inter.block_number);
                    })
                    .or_insert((inter.protocol, inter.block_number, inter.block_number));
            }
            interactions.push(DiscoveredInteraction {
                block_number: inter.block_number,
                tx_hash: inter.tx_hash,
                tx_index: inter.tx_index,
                log_index: inter.log_index,
                emitter: inter.emitter,
                protocol: inter.protocol,
                event_name: inter.event_name,
                direction: inter.direction,
                asset: inter.asset,
                amount: inter.amount,
                token_id: inter.token_id,
            });
        }

        let mut nft_transfers = Vec::new();
        let mut nft_holdings: BTreeMap<(Address, U256), (ProtocolId, bool, u64, u64)> =
            BTreeMap::new();
        for &ev in &self.nft_transfers {
            if ev.block_number < from_block || ev.block_number > to_block {
                continue;
            }
            nft_transfers.push(ev);
            nft_holdings
                .entry((ev.nfpm, ev.token_id))
                .and_modify(|entry| {
                    entry.1 = ev.held_after;
                    entry.2 = entry.2.min(ev.block_number);
                    entry.3 = entry.3.max(ev.block_number);
                })
                .or_insert((ev.protocol, ev.held_after, ev.block_number, ev.block_number));
        }

        Self {
            interactions,
            checkpoint_contract_count: Some(touched_contracts.len()),
            touched_contracts,
            nft_holdings,
            nft_transfers,
            erc20_transfer_meta: BTreeMap::new(),
            protocol_legs: BTreeMap::new(),
            dex_swaps: BTreeMap::new(),
        }
    }
}

/// Runs generalized, 100% RPC-only arbitrary-wallet position discovery across Top-50 protocols
/// (`SPEC-08 §4.2–4.3`, `SPEC-05 §6`).
///
/// Consumes [`build_chain_discovery_spec`], executes adaptive chunked `eth_getLogs` (`Transfer`
/// to/from wallet + protocol `Deposit`/`Withdraw`/`Mint`/`Burn`/`Supply`/`Borrow`/`Repay`/`Claim`
/// topic0s), and executes batched EIP-1898-pinned `Multicall3.aggregate3` probes to reconstruct
/// active and historical positions with honest [`Known`] availability.
///
/// # Errors
///
/// Returns [`IndexerError`] on invalid inputs (`owner == Address::ZERO`, `from_block > to_block`),
/// transport failures, or EIP-1898 canonicality errors.
pub async fn discover_wallet_positions(
    client: &ErpcClient,
    registry: &ContractRegistry,
    store: Option<&IndexerStore>,
    req: &WalletDiscoveryRequest,
) -> Result<WalletDiscoveryReport, IndexerError> {
    if req.owner == Address::ZERO {
        return Err(IndexerError::InvalidInput(Cow::Borrowed(
            "discovery owner address must be non-zero",
        )));
    }
    if req.from_block > req.to_block {
        return Err(IndexerError::InvalidInput(Cow::Borrowed(
            "discovery from_block must be <= to_block",
        )));
    }

    let spec = build_chain_discovery_spec(registry, req.chain, req.owner, &req.protocols)?;
    let header = match req.snapshot_header {
        Some(hdr) => {
            if hdr.chain != req.chain {
                return Err(IndexerError::InvalidInput(Cow::Borrowed(
                    "snapshot_header chain disagrees with WalletDiscoveryRequest chain",
                )));
            }
            hdr
        }
        None => {
            client
                .fetch_snapshot_header(req.chain, BlockNumberOrTag::Number(req.to_block))
                .await?
        }
    };

    let footprint = scan_wallet_log_footprint(
        client,
        registry,
        store,
        &spec,
        WalletLogScanBounds {
            pin_header: header,
            from_block: req.from_block,
            to_block: req.to_block,
            initial_chunk_size: req.initial_log_chunk_size.max(1),
        },
    )
    .await?;

    let (native_balance, positions, failed_probe_count) = if header.block_number < req.to_block {
        let sliced = footprint.at_block(header.block_number);
        execute_pinned_discovery_probes(
            client,
            registry,
            &header,
            &spec,
            &sliced,
            &req.extra_tokens,
            req.unanswered_balances,
        )
        .await?
    } else {
        execute_pinned_discovery_probes(
            client,
            registry,
            &header,
            &spec,
            &footprint,
            &req.extra_tokens,
            req.unanswered_balances,
        )
        .await?
    };

    Ok(WalletDiscoveryReport {
        chain: req.chain,
        owner: req.owner,
        header,
        scanned_from_block: req.from_block,
        scanned_to_block: req.to_block,
        native_balance,
        positions,
        interactions: footprint.interactions,
        failed_probe_count,
    })
}

/// Scans adaptive chunked `eth_getLogs` for an arbitrary wallet across `[from_block, to_block]`
/// using all wallet-indexed `topic0` filters from [`DiscoveryProbeSpec`] plus claim/withdraw/burn/
/// wrap/swap lifecycle events, resolving pinned ERC-4626 `asset()` tokens and targeted counterparty
/// DEX `Swap` logs (`R3-M6`).
#[expect(
    clippy::too_many_lines,
    reason = "partitions topic filters by owner slot, deduplicates chunked eth_getLogs, resolves pinned ERC-4626 assets, updates watermarks, and builds footprint"
)]
pub(crate) async fn scan_wallet_log_footprint(
    client: &ErpcClient,
    registry: &ContractRegistry,
    store: Option<&IndexerStore>,
    spec: &DiscoveryProbeSpec,
    bounds: WalletLogScanBounds,
) -> Result<WalletLogFootprint, IndexerError> {
    let from_block = bounds.from_block;
    let to_block = bounds.to_block;
    let initial_chunk_size = bounds.initial_chunk_size;

    let mut filters = spec.log_filters.clone();
    append_extra_wallet_log_filters(&mut filters);

    let (scan_batches, filter_lookup) = build_wallet_log_scan_batches(
        spec.chain,
        from_block,
        to_block,
        initial_chunk_size,
        spec.owner,
        &filters,
    );

    // Deduplicate logs across overlapping topic scans by (block, tx_idx, log_idx).
    // Dispatch independent topic batches concurrently (bounded by client-wide RPC semaphore)
    // instead of sequentially, falling back to halved topic0 lists on single-block limit
    // exhaustion so merging 5->3 scans never fails where narrower topic scans succeed.
    let mut deduped: BTreeMap<(u64, u64, u64), Log> = BTreeMap::new();
    let scan_results = run_bounded_indexed(
        4,
        scan_batches
            .into_iter()
            .map(|scan| execute_wallet_log_scan_batch(client, scan)),
    )
    .await?;
    for logs in scan_results {
        for log in logs {
            if log.removed {
                continue;
            }
            let (Some(blk), Some(tx_idx), Some(log_idx)) =
                (log.block_number, log.transaction_index, log.log_index)
            else {
                continue;
            };
            deduped.entry((blk, tx_idx, log_idx)).or_insert(log);
        }
    }
    // Re-verify `pin_header` canonicality AFTER adaptive log scanning so torn reorgs fail closed.
    client.verify_header_canonical(&bounds.pin_header).await?;

    // Resolve concrete ERC-4626 underlying `asset()` addresses AND concrete DEX pool token pairs
    // (`token0`/`token1` / Curve `coins`) concurrently via EIP-1898-pinned Multicall3 (`R3-M6` / `R4-M3`).
    let (erc4626_assets, swap_tokens) = tokio::try_join!(
        resolve_erc4626_underlying_assets(client, registry, &bounds.pin_header, &deduped),
        resolve_dex_swap_tokens(client, registry, &bounds.pin_header, deduped.values()),
    )?;

    // Persist resumable watermark in redb when store is provided.
    if let Some(st) = store {
        let topic_hash = compute_topic_set_hash(&filters);
        let prev = st.get_log_watermark(spec.chain, spec.owner, topic_hash)?;
        if prev.is_none_or(|p| to_block > p) {
            st.set_log_watermark(spec.chain, spec.owner, topic_hash, to_block)?;
        }
    }

    let mut footprint = WalletLogFootprint::default();
    let mut contract_index_matches = true;
    let chain_id = spec.chain.chain_id();

    for ((blk, tx_idx, log_idx), log) in deduped {
        let emitter = log.address();
        let Some(&topic0) = log.topics().first() else {
            continue;
        };
        let protocol = registry
            .get_by_address(chain_id, emitter)
            .and_then(|vc| {
                hpm_protocols::protocol_from_manifest_fields(
                    &vc.protocol,
                    &vc.version,
                    vc.archetype,
                )
            })
            .or_else(|| filter_lookup.get(&topic0).map(|&(p, _)| p))
            .unwrap_or(ProtocolId::Weth);
        let event_name = filter_lookup
            .get(&topic0)
            .map_or("UnknownEvent", |&(_, name)| name);

        let interaction = decode_wallet_interaction(
            spec.owner, blk, tx_idx, log_idx, emitter, protocol, event_name, &log,
        );

        let is_dex_swap = is_dex_swap_topic(topic0);

        // Record ERC-20 transfer counterparties, decoded DEX `Swap` corroborations, and exact 1:1
        // protocol lifecycle legs (`M13` / `R2-M6` / `R3-M6`).
        if topic0 == erc20_abi::Transfer::SIGNATURE_HASH && log.topics().len() == 3 {
            footprint.erc20_transfer_meta.insert(
                (blk, tx_idx, log_idx),
                TransferCounterpartyMeta {
                    from: topic_to_address(log.topics().get(1).copied()),
                    to: topic_to_address(log.topics().get(2).copied()),
                },
            );
        } else if is_dex_swap {
            if let Some(ev) = extract_dex_swap_evidence(spec.owner, emitter, &log, &swap_tokens) {
                let tx_key = interaction_tx_key(&interaction);
                footprint.dex_swaps.entry(tx_key).or_default().push(ev);
            }
        } else {
            let tx_key = interaction_tx_key(&interaction);
            let legs = footprint.protocol_legs.entry(tx_key).or_default();
            extract_protocol_lifecycle_legs(
                spec.owner,
                emitter,
                &log,
                registry,
                chain_id,
                &erc4626_assets,
                legs,
            );
            if legs.is_empty() {
                footprint.protocol_legs.remove(&tx_key);
            }
        }

        // Track NFT holdings ONLY for verified CLMM NFPM / position-manager contracts in
        // `registry` (preventing arbitrary non-CLMM ERC-721s like ENS/veNFT/spam NFTs from being
        // probed with `UniV3.positions(tokenId)` and poisoning portfolio valuation!). Never insert
        // pure DEX Swap emitters or ERC-721 NFT contracts as fake ERC-20 `touched_contracts`.
        let indexed = if topic0 == erc721_abi::Transfer::SIGNATURE_HASH
            && log.topics().len() == 4
            && let Some(token_id) = interaction.token_id
        {
            if is_verified_clmm_nfpm(registry, chain_id, emitter) {
                let to_addr = topic_to_address(log.topics().get(2).copied());
                // Self-transfer (`from == owner && to == owner`) leaves the NFT held by `spec.owner`!
                let held_now = to_addr == Some(spec.owner);
                footprint.nft_transfers.push(NftTransferRecord {
                    block_number: blk,
                    nfpm: emitter,
                    protocol,
                    token_id,
                    held_after: held_now,
                });
                footprint
                    .nft_holdings
                    .entry((emitter, token_id))
                    .and_modify(|entry| {
                        entry.1 = held_now;
                        entry.2 = entry.2.min(blk);
                        entry.3 = entry.3.max(blk);
                    })
                    .or_insert((protocol, held_now, blk, blk));
            }
            false
        } else if !is_dex_swap {
            footprint
                .touched_contracts
                .entry(emitter)
                .and_modify(|entry| {
                    entry.1 = entry.1.min(blk);
                    entry.2 = entry.2.max(blk);
                })
                .or_insert((protocol, blk, blk));
            true
        } else {
            false
        };

        // Discovery uses topics, whereas checkpoint slicing uses decoded event
        // names. A disagreement disables the membership shortcut for this scan.
        contract_index_matches &= indexed == interaction.is_contract_touch();
        footprint.interactions.push(interaction);
    }
    if contract_index_matches {
        footprint.checkpoint_contract_count = Some(footprint.touched_contracts.len());
    }

    // Coalesced compact-span lookup for non-wallet-indexed DEX `Swap` events (e.g. Balancer V2/V3
    // `Vault.Swap` or router-internal swaps) ONLY on blocks/counterparties that actually exhibit an
    // opposing-token transfer pair (`R3-M6` / `R4-M3`).
    fetch_corroborating_counterparty_swaps(
        client,
        registry,
        &bounds.pin_header,
        spec.chain,
        spec.owner,
        initial_chunk_size,
        &mut footprint,
    )
    .await?;

    Ok(footprint)
}

struct WalletLogScanBatch {
    request: LogScanRequest,
    owner_slot: usize,
    owner_topic: B256,
}

fn make_wallet_log_request(
    chain: Chain,
    from_block: u64,
    to_block: u64,
    initial_chunk_size: u64,
    topic0s: Vec<B256>,
    owner_slot: usize,
    owner_topic: B256,
) -> WalletLogScanBatch {
    let mut request = LogScanRequest::new(chain, from_block, to_block);
    request.initial_chunk_size = initial_chunk_size;
    request.topics[0] = Some(topic0s);
    if let Some(slot) = request.topics.get_mut(owner_slot) {
        *slot = Some(vec![owner_topic]);
    }
    WalletLogScanBatch {
        request,
        owner_slot,
        owner_topic,
    }
}

/// Executes a wallet-scoped [`WalletLogScanBatch`] via [`ErpcClient::get_logs_adaptive`].
///
/// If a single block exceeds the upstream per-response log limit while querying a merged
/// `topics[0]` OR-list (`RpcError::ChunkLimitExhausted`), isolates that block (preserving full
/// merged-topic scans before and after it) and iteratively halves `topics[0]` down to individual
/// signatures so the 5->3 topic collapse never aborts where narrower topic filters succeed.
async fn execute_wallet_log_scan_batch(
    client: &ErpcClient,
    initial: WalletLogScanBatch,
) -> Result<Vec<Log>, IndexerError> {
    let mut stack: Vec<WalletLogScanBatch> = vec![initial];
    let mut out: Vec<Log> = Vec::new();

    while let Some(batch) = stack.pop() {
        match client.get_logs_adaptive(&batch.request).await {
            Ok(mut logs) => out.append(&mut logs),
            Err(RpcError::ChunkLimitExhausted { block, detail }) => {
                let topic0s = batch.request.topics[0].as_deref().unwrap_or_default();
                if topic0s.len() <= 1 {
                    return Err(IndexerError::Rpc(RpcError::ChunkLimitExhausted {
                        block,
                        detail,
                    }));
                }

                let chain = batch.request.chain;
                let from_block = batch.request.from_block;
                let to_block = batch.request.to_block;
                let chunk_size = batch.request.initial_chunk_size;
                let owner_slot = batch.owner_slot;
                let owner_topic = batch.owner_topic;
                let mid = topic0s.len() / 2;
                let (left_topics, right_topics) = topic0s.split_at(mid);

                // Push in reverse chronological order so LIFO evaluates from low to high block.
                if block < from_block || block > to_block {
                    stack.push(make_wallet_log_request(
                        chain,
                        from_block,
                        to_block,
                        chunk_size,
                        right_topics.to_vec(),
                        owner_slot,
                        owner_topic,
                    ));
                    stack.push(make_wallet_log_request(
                        chain,
                        from_block,
                        to_block,
                        chunk_size,
                        left_topics.to_vec(),
                        owner_slot,
                        owner_topic,
                    ));
                    continue;
                }

                if block < to_block {
                    stack.push(make_wallet_log_request(
                        chain,
                        block.saturating_add(1),
                        to_block,
                        chunk_size,
                        topic0s.to_vec(),
                        owner_slot,
                        owner_topic,
                    ));
                }
                stack.push(make_wallet_log_request(
                    chain,
                    block,
                    block,
                    1,
                    right_topics.to_vec(),
                    owner_slot,
                    owner_topic,
                ));
                stack.push(make_wallet_log_request(
                    chain,
                    block,
                    block,
                    1,
                    left_topics.to_vec(),
                    owner_slot,
                    owner_topic,
                ));
                if block > from_block {
                    stack.push(make_wallet_log_request(
                        chain,
                        from_block,
                        block.saturating_sub(1),
                        chunk_size,
                        topic0s.to_vec(),
                        owner_slot,
                        owner_topic,
                    ));
                }
            }
            Err(err) => return Err(IndexerError::Rpc(err)),
        }
    }

    Ok(out)
}

/// Partitions wallet-scoped [`LogTopicFilterSpec`]s by indexed owner slot, merging
/// [`OwnerTopicSlot::Topic1OrTopic2`] into the deduplicated `topics[1]` and `topics[2]` OR-lists
/// (collapsing 5 full-chain `eth_getLogs` scans to 3 while preserving bit-identical log coverage).
fn build_wallet_log_scan_batches(
    chain: Chain,
    from_block: u64,
    to_block: u64,
    initial_chunk_size: u64,
    owner: Address,
    filters: &[LogTopicFilterSpec],
) -> (
    Vec<WalletLogScanBatch>,
    BTreeMap<B256, (ProtocolId, &'static str)>,
) {
    let owner_topic = B256::left_padding_from(owner.as_slice());

    // Group wallet-scoped filters by indexed owner topic slot so every eth_getLogs request is
    // strictly scoped to `owner` (zero unbounded global scans!). Merging `Topic1OrTopic2` into
    // `topic1_list` and `topic2_list` eliminates redundant full-chain scans on identical owner slots.
    let mut topic1_list = Vec::new();
    let mut topic2_list = Vec::new();
    let mut topic3_list = Vec::new();
    let mut filter_lookup: BTreeMap<B256, (ProtocolId, &'static str)> = BTreeMap::new();

    for f in filters {
        filter_lookup
            .entry(f.topic0)
            .or_insert((f.protocol, f.event_name));
        match f.owner_slot {
            OwnerTopicSlot::Topic1 => push_unique(&mut topic1_list, f.topic0),
            OwnerTopicSlot::Topic2 => push_unique(&mut topic2_list, f.topic0),
            OwnerTopicSlot::Topic3 => push_unique(&mut topic3_list, f.topic0),
            OwnerTopicSlot::Topic1OrTopic2 => {
                push_unique(&mut topic1_list, f.topic0);
                push_unique(&mut topic2_list, f.topic0);
            }
            OwnerTopicSlot::GlobalFactory => {}
        }
    }

    let mut scan_batches: Vec<WalletLogScanBatch> = Vec::with_capacity(3);
    for (slot_idx, topic0_list) in [
        (1_usize, &topic1_list),
        (2_usize, &topic2_list),
        (3_usize, &topic3_list),
    ] {
        for chunk in topic0_list.chunks(MAX_WALLET_LOG_TOPIC0_OR_LEN) {
            scan_batches.push(make_wallet_log_request(
                chain,
                from_block,
                to_block,
                initial_chunk_size,
                chunk.to_vec(),
                slot_idx,
                owner_topic,
            ));
        }
    }

    (scan_batches, filter_lookup)
}

async fn fetch_native_balance_pinned(
    client: &ErpcClient,
    header: &SnapshotHeader,
    owner: Address,
    unanswered: UnansweredBalances,
) -> Result<Known<U256>, IndexerError> {
    match client.get_balance_pinned_retrying(header, owner).await {
        Ok(bal) => Ok(Known::Known(bal)),
        Err(err @ RpcError::ReorgDetected { .. }) => Err(IndexerError::Rpc(err)),
        Err(err) if unanswered == UnansweredBalances::Fail && !err.is_chain_answer() => {
            Err(IndexerError::Rpc(err))
        }
        Err(err) => Ok(Known::Unavailable(
            err.unavailable_reason()
                .unwrap_or(UnavailableReason::RpcTimeout),
        )),
    }
}

/// Bytes that a manifest probe of `function` returns at least.
fn shortest_probe_reply(function: [u8; 4]) -> usize {
    const LONGER_THAN_A_WORD: [([u8; 4], usize); 6] = [
        reply_of::<aave_v3_abi::getUserAccountDataCall>(),
        reply_of::<aave_v4_abi::getUserAccountDataCall>(),
        reply_of::<moonwell_abi::getAccountLiquidityCall>(),
        reply_of::<moonwell_abi::getOutstandingRewardsForUserCall>(),
        reply_of::<pendle_abi::readTokensCall>(),
        reply_of::<solidly_v2_abi::poolFactoriesCall>(),
    ];
    const fn reply_of<C: SolCall>() -> ([u8; 4], usize) {
        (C::SELECTOR, shortest_reply::<C>())
    }
    LONGER_THAN_A_WORD
        .into_iter()
        .find_map(|(selector, bytes)| (selector == function).then_some(bytes))
        .unwrap_or(32)
}

/// Executes batched EIP-1898-pinned `Multicall3` probes (folding `Multicall3.getEthBalance(owner)`
/// into the same batch with `eth_getBalance` fallback) for `spec.owner` at `header`, expanding
/// manifest probes with log-discovered contracts and CLMM NFTs.
#[expect(
    clippy::too_many_lines,
    reason = "merges manifest probes with log-discovered tokens/NFTs, folds native balance into Multicall3, enforces transferred-out NFT guard, and decodes every ProbeKind"
)]
pub(crate) async fn execute_pinned_discovery_probes(
    client: &ErpcClient,
    registry: &ContractRegistry,
    header: &SnapshotHeader,
    spec: &DiscoveryProbeSpec,
    footprint: &WalletLogFootprint,
    extra_tokens: &[Address],
    unanswered: UnansweredBalances,
) -> Result<(Known<U256>, Vec<DiscoveredPosition>, usize), IndexerError> {
    // 1. Combine manifest probes + log-discovered ERC-20/vault contracts + extra tokens + NFTs.
    let mut probes: Vec<MulticallProbeCall> = Vec::with_capacity(
        spec.multicall_probes
            .len()
            .saturating_add(footprint.touched_contracts.len())
            .saturating_add(extra_tokens.len())
            .saturating_add(footprint.nft_holdings.len()),
    );
    // Track ALL manifest-probed contract targets (both ERC-20 and non-ERC-20 protocol contracts
    // like Aave Pool/Spoke, Makina Machine, Moonwell Comptroller, NFPM, etc.) so log touches on
    // non-ERC-20 protocol contracts NEVER append a bogus `ERC20.balanceOf()` probe that reverts
    // and clobbers a primary protocol observation!
    let mut probed_or_manifest_targets: BTreeSet<Address> = BTreeSet::new();

    for p in &spec.multicall_probes {
        probed_or_manifest_targets.insert(p.target);
        probes.push(p.clone());
    }

    for (&contract, &(protocol, _, _)) in &footprint.touched_contracts {
        if probed_or_manifest_targets.insert(contract) {
            probes.push(probe_erc20_balance(protocol, contract, spec.owner));
        }
    }

    for &tok in extra_tokens {
        if tok != Address::ZERO && probed_or_manifest_targets.insert(tok) {
            probes.push(probe_erc20_balance(ProtocolId::Weth, tok, spec.owner));
        }
    }

    let mut nft_probe_token_ids: BTreeMap<usize, U256> = BTreeMap::new();
    let mut closed_nfts: Vec<DiscoveredPosition> = Vec::new();
    for (&(nfpm, token_id), &(protocol, held_now, first_seen, last_seen)) in &footprint.nft_holdings
    {
        if held_now {
            let probe_idx = probes.len();
            nft_probe_token_ids.insert(probe_idx, token_id);
            probes.push(probe_clmm_position(protocol, nfpm, token_id));
        } else {
            // NFT was transferred out before `header` — do NOT attribute the new owner's live
            // liquidity to `spec.owner`! Record cleanly as `HistoricalClosed`.
            closed_nfts.push(DiscoveredPosition {
                protocol,
                contract: nfpm,
                kind: DiscoveredPositionKind::ClmmNft,
                status: PositionActivityStatus::HistoricalClosed,
                balance_or_shares: Known::Known(U256::ZERO),
                debt_amount: None,
                claimable_rewards: None,
                exchange_rate_e18: None,
                clmm_detail: None,
                lending_detail: None,
                yield_tag: YieldComponentKind::SwapFees,
                first_seen_block: Some(first_seen),
                last_seen_block: Some(last_seen),
            });
        }
    }

    if probes.is_empty() {
        let native_balance =
            fetch_native_balance_pinned(client, header, spec.owner, unanswered).await?;
        return Ok((native_balance, closed_nfts, 0));
    }

    // 2. Fold `Multicall3.getEthBalance(owner)` into the same `aggregate3` batch to save 1 full
    //    RTT per discovery/checkpoint, falling back to `get_balance_pinned` if the subcall fails
    //    or Multicall3 is unavailable at `header`.
    let mut mc_requests: Vec<MulticallRequest> = Vec::with_capacity(probes.len().saturating_add(1));
    for p in &probes {
        mc_requests.push(MulticallRequest {
            target: p.target,
            call_data: Bytes::clone(&p.calldata),
            failure_policy: if p.allow_failure {
                MulticallFailurePolicy::AllowIndividualFailure
            } else {
                MulticallFailurePolicy::RevertOnFailure
            },
        });
    }
    mc_requests.push(MulticallRequest::allow_failure(
        MULTICALL3_ADDRESS,
        Bytes::from(getEthBalanceCall { addr: spec.owner }.abi_encode()),
    ));

    // Only contracts from the manifest: one from the logs may return junk every time, and anybody
    // could then break the analysis of a wallet by sending it such a token. Multicall3 is not listed
    // because `eth_getBalance` replaces a damaged `getEthBalance`.
    let mut manifest_contracts = KnownReplies::new();
    for probe in &spec.multicall_probes {
        if let Some(&function) = probe.calldata.first_chunk::<4>() {
            manifest_contracts.insert(probe.target, function, shortest_probe_reply(function));
        }
    }
    // The logs and the request add functions of other contracts that we know, such as the NFT managers.
    // None of them uses up all the gas.
    let chain_id = header.chain.chain_id();
    for probe in &probes {
        if registry.get_by_address(chain_id, probe.target).is_some() {
            manifest_contracts.insert_readable(probe.target);
        }
    }
    for (token, _) in canonical_oracle_token_specs(header.chain) {
        manifest_contracts.insert_readable(token);
    }
    let results = match client
        .multicall3_pinned_retrying_known(header, &mc_requests, &manifest_contracts)
        .await
    {
        Ok(res) => res,
        Err(err @ RpcError::ReorgDetected { .. }) => return Err(IndexerError::Rpc(err)),
        Err(err) if unanswered == UnansweredBalances::Fail && !err.is_chain_answer() => {
            return Err(IndexerError::Rpc(err));
        }
        Err(err) => {
            // Whole-batch failure (e.g., archive state unavailable at historical block or
            // pre-Multicall3 block): fall back to `get_balance_pinned` for native balance and
            // return honest `Known::Unavailable` for every tracked position instead of fabricating 0!
            let reason = match err.unavailable_reason() {
                Some(UnavailableReason::ArchiveUnavailable) => {
                    UnavailableReason::ArchiveUnavailable
                }
                // Not even a revert of the batch says that one of its calls reverts.
                _ => UnavailableReason::RpcTimeout,
            };
            let is_pruned =
                err.is_chain_answer() && reason == UnavailableReason::ArchiveUnavailable;
            let native_balance = if is_pruned {
                // The balance is part of the state that no node has.
                Known::Unavailable(UnavailableReason::ArchiveUnavailable)
            } else {
                fetch_native_balance_pinned(client, header, spec.owner, unanswered).await?
            };
            let unavailable_positions =
                build_unavailable_positions(&probes, footprint, &reason, &nft_probe_token_ids);
            return Ok((native_balance, unavailable_positions, probes.len()));
        }
    };

    let native_balance = match results
        .get(probes.len())
        .filter(|res| res.succeeded)
        .and_then(|res| getEthBalanceCall::abi_decode_returns(res.return_data.as_ref()).ok())
    {
        Some(bal) => Known::Known(bal),
        None => fetch_native_balance_pinned(client, header, spec.owner, unanswered).await?,
    };
    let probe_results = results.get(..probes.len()).unwrap_or(&results);

    // 3. Aggregate decoded probe results per (contract, optional_token_id) key.
    let mut acc_map: BTreeMap<(Address, Option<U256>), PositionAccumulator> = BTreeMap::new();
    let mut failed_probe_count: usize = 0;

    for (idx, (probe, res)) in probes.iter().zip(probe_results.iter()).enumerate() {
        let token_id_opt = nft_probe_token_ids.get(&idx).copied();
        let seen_bounds = token_id_opt.map_or_else(
            || {
                footprint
                    .touched_contracts
                    .get(&probe.target)
                    .map(|&(_, first, last)| (first, last))
            },
            |tid| {
                footprint
                    .nft_holdings
                    .get(&(probe.target, tid))
                    .map(|&(_, _, first, last)| (first, last))
            },
        );

        let acc = acc_map
            .entry((probe.target, token_id_opt))
            .or_insert_with(|| PositionAccumulator::new(probe, seen_bounds));

        if !res.succeeded {
            failed_probe_count = failed_probe_count.saturating_add(1);
            // Another node may run the call, so the row must not be cached.
            let failure = if res.is_unreadable() {
                ProbeFailure::Unreadable
            } else {
                ProbeFailure::Reverted
            };
            acc.record_failure(probe.kind, failure);
            continue;
        }

        if !decode_probe_result(probe, res, token_id_opt, acc) {
            failed_probe_count = failed_probe_count.saturating_add(1);
            acc.record_failure(probe.kind, ProbeFailure::Reverted);
        }
    }

    // 4. Finalize positions: emit active positions, historically touched closed positions, and
    //    unverified positions (omitting manifest-only contracts with verified zero balance and zero
    //    historical interactions).
    let mut positions = Vec::with_capacity(acc_map.len().saturating_add(closed_nfts.len()));
    for acc in acc_map.into_values() {
        if let Some(pos) = acc.finalize() {
            positions.push(pos);
        }
    }
    positions.extend(closed_nfts);

    Ok((native_balance, positions, failed_probe_count))
}

/// Why a probe has no value.
#[derive(Clone, Copy)]
enum ProbeFailure {
    Reverted,
    /// See [`MulticallResult::is_unreadable`].
    Unreadable,
}

impl ProbeFailure {
    const fn value<T>(self) -> Known<T> {
        Known::Unavailable(match self {
            Self::Reverted => UnavailableReason::ViewCallReverted,
            Self::Unreadable => UnavailableReason::RpcTimeout,
        })
    }
}

struct PositionAccumulator {
    protocol: ProtocolId,
    contract: Address,
    kind: DiscoveredPositionKind,
    yield_tag: YieldComponentKind,
    balance_or_shares: Option<Known<U256>>,
    debt_amount: Option<Known<U256>>,
    claimable_rewards: Option<Known<U256>>,
    exchange_rate_e18: Option<Known<U256>>,
    vault_total_assets: Option<U256>,
    vault_total_supply: Option<U256>,
    clmm_detail: Option<Known<ClmmPositionObservation>>,
    lending_detail: Option<Known<LendingAccountObservation>>,
    first_seen_block: Option<u64>,
    last_seen_block: Option<u64>,
    had_primary_failure: bool,
}

impl PositionAccumulator {
    fn new(probe: &MulticallProbeCall, seen_bounds: Option<(u64, u64)>) -> Self {
        let kind = default_kind_for_probe(probe.kind);
        Self {
            protocol: probe.protocol,
            contract: probe.target,
            kind,
            yield_tag: probe.yield_tag,
            balance_or_shares: None,
            debt_amount: None,
            claimable_rewards: None,
            exchange_rate_e18: None,
            vault_total_assets: None,
            vault_total_supply: None,
            clmm_detail: None,
            lending_detail: None,
            first_seen_block: seen_bounds.map(|b| b.0),
            last_seen_block: seen_bounds.map(|b| b.1),
            had_primary_failure: false,
        }
    }

    const fn record_failure(&mut self, probe_kind: ProbeKind, failure: ProbeFailure) {
        match probe_kind {
            ProbeKind::Erc20BalanceOf | ProbeKind::Erc721BalanceOf => {
                // Never let a secondary/synthetic ERC-20 balanceOf revert overwrite an already-
                // decoded primary protocol observation (e.g., Aave/Makina/Moonwell)!
                if !matches!(self.balance_or_shares, Some(Known::Known(_))) {
                    self.balance_or_shares = Some(failure.value());
                    self.had_primary_failure = true;
                }
            }
            ProbeKind::ClmmPositionByTokenId | ProbeKind::UniV4PositionInfo => {
                self.kind = DiscoveredPositionKind::ClmmNft;
                self.clmm_detail = Some(failure.value());
                self.balance_or_shares = Some(failure.value());
                self.had_primary_failure = true;
            }
            ProbeKind::AaveAccountData
            | ProbeKind::AaveV4SpokeAccountData
            | ProbeKind::MoonwellAccountLiquidity => {
                self.kind = DiscoveredPositionKind::LendingAccount;
                self.lending_detail = Some(failure.value());
                self.balance_or_shares = Some(failure.value());
                self.debt_amount = Some(failure.value());
                self.had_primary_failure = true;
            }
            ProbeKind::MorphoMarketPosition => {
                self.kind = DiscoveredPositionKind::MorphoMarket;
                self.lending_detail = Some(failure.value());
                self.balance_or_shares = Some(failure.value());
                self.debt_amount = Some(failure.value());
                self.had_primary_failure = true;
            }
            ProbeKind::MoonwellMTokenState => {
                self.kind = DiscoveredPositionKind::LendingMarket;
                if self.debt_amount.is_none() {
                    self.debt_amount = Some(failure.value());
                }
                if self.exchange_rate_e18.is_none() {
                    self.exchange_rate_e18 = Some(failure.value());
                }
                self.had_primary_failure = true;
            }
            ProbeKind::AaveV3UserReserveData | ProbeKind::AaveV4SpokePosition => {
                self.kind = DiscoveredPositionKind::LendingMarket;
                self.balance_or_shares = Some(failure.value());
                self.debt_amount = Some(failure.value());
                self.had_primary_failure = true;
            }
            ProbeKind::MoonwellRewardsOwed => {
                self.kind = DiscoveredPositionKind::LendingMarket;
                self.claimable_rewards = Some(failure.value());
                self.had_primary_failure = true;
            }
            ProbeKind::GaugePositionAndRewards => {
                self.kind = DiscoveredPositionKind::StakedGauge;
                self.claimable_rewards = Some(failure.value());
                self.had_primary_failure = true;
            }
            ProbeKind::Erc4626Valuation
            | ProbeKind::BeefyPricePerFullShare
            | ProbeKind::LiquidStakingExchangeRate
            | ProbeKind::CurveVirtualPrice
                if self.exchange_rate_e18.is_none() =>
            {
                self.exchange_rate_e18 = Some(failure.value());
            }
            ProbeKind::BeefyClmPreviewWithdraw => {
                self.kind = DiscoveredPositionKind::VaultShares;
                self.had_primary_failure = true;
            }
            _ => {}
        }
    }

    fn finalize(mut self) -> Option<DiscoveredPosition> {
        // Compute ERC-4626 PPS = totalAssets * 1e18 / totalSupply if both were observed.
        if self.exchange_rate_e18.is_none()
            && let (Some(assets), Some(supply)) = (self.vault_total_assets, self.vault_total_supply)
            && !supply.is_zero()
        {
            let wad = U256::from(1_000_000_000_000_000_000u128);
            if let Some(rate) = assets.checked_mul(wad).and_then(|p| p.checked_div(supply)) {
                self.exchange_rate_e18 = Some(Known::Known(rate));
            }
        }

        let balance = self.balance_or_shares.unwrap_or(Known::Known(U256::ZERO));
        let has_nonzero_balance = matches!(balance, Known::Known(v) if !v.is_zero());
        let has_nonzero_debt = matches!(self.debt_amount, Some(Known::Known(v)) if !v.is_zero());
        let has_nonzero_rewards =
            matches!(self.claimable_rewards, Some(Known::Known(v)) if !v.is_zero());
        let has_nonzero_clmm = matches!(
            self.clmm_detail,
            Some(Known::Known(c)) if c.liquidity > 0 || c.tokens_owed0 > 0 || c.tokens_owed1 > 0
        );
        let has_nonzero_lending = matches!(
            self.lending_detail,
            Some(Known::Known(l))
                if !l.total_collateral_base.is_zero()
                    || !l.total_debt_base.is_zero()
                    || !l.available_borrows_base.is_zero()
        );

        let is_active = has_nonzero_balance
            || has_nonzero_debt
            || has_nonzero_rewards
            || has_nonzero_clmm
            || has_nonzero_lending;
        let seen_historically = self.first_seen_block.is_some();

        let status = if is_active {
            PositionActivityStatus::Active
        } else if self.had_primary_failure || !matches!(balance, Known::Known(_)) {
            PositionActivityStatus::Unverified
        } else if seen_historically {
            PositionActivityStatus::HistoricalClosed
        } else {
            // Untouched manifest contract with verified zero balance/debt/rewards -> omit noise.
            return None;
        };

        Some(DiscoveredPosition {
            protocol: self.protocol,
            contract: self.contract,
            kind: self.kind,
            status,
            balance_or_shares: balance,
            debt_amount: self.debt_amount,
            claimable_rewards: self.claimable_rewards,
            exchange_rate_e18: self.exchange_rate_e18,
            clmm_detail: self.clmm_detail,
            lending_detail: self.lending_detail,
            yield_tag: self.yield_tag,
            first_seen_block: self.first_seen_block,
            last_seen_block: self.last_seen_block,
        })
    }
}

const fn default_kind_for_probe(kind: ProbeKind) -> DiscoveredPositionKind {
    match kind {
        ProbeKind::Erc20BalanceOf
        | ProbeKind::LiquidStakingExchangeRate
        | ProbeKind::CurveVirtualPrice
        | ProbeKind::FactoryEnumeration => DiscoveredPositionKind::TokenBalance,
        ProbeKind::Erc4626Valuation
        | ProbeKind::BeefyPricePerFullShare
        | ProbeKind::BeefyClmPreviewWithdraw => DiscoveredPositionKind::VaultShares,
        ProbeKind::Erc721BalanceOf
        | ProbeKind::ClmmPositionByTokenId
        | ProbeKind::UniV4PoolState
        | ProbeKind::UniV4PositionInfo => DiscoveredPositionKind::ClmmNft,
        ProbeKind::AaveAccountData
        | ProbeKind::AaveV4SpokeAccountData
        | ProbeKind::AaveV4RiskPremium
        | ProbeKind::MoonwellAccountLiquidity => DiscoveredPositionKind::LendingAccount,
        ProbeKind::AaveV3UserReserveData
        | ProbeKind::AaveV4SpokePosition
        | ProbeKind::MoonwellMTokenState
        | ProbeKind::MoonwellRewardsOwed => DiscoveredPositionKind::LendingMarket,
        ProbeKind::GaugePositionAndRewards => DiscoveredPositionKind::StakedGauge,
        ProbeKind::PendleMarketSnapshot | ProbeKind::SpectraPrincipalSnapshot => {
            DiscoveredPositionKind::YieldToken
        }
        ProbeKind::MakinaMachineSnapshot | ProbeKind::MakinaSecurityModuleSnapshot => {
            DiscoveredPositionKind::MakinaVault
        }
        ProbeKind::MorphoMarketPosition => DiscoveredPositionKind::MorphoMarket,
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "closed exhaustive ABI decoder across all ProbeKind variants"
)]
fn decode_probe_result(
    probe: &MulticallProbeCall,
    res: &MulticallResult,
    token_id_opt: Option<U256>,
    acc: &mut PositionAccumulator,
) -> bool {
    let raw = res.return_data.as_ref();
    let sel = probe.calldata.get(..4);

    match probe.kind {
        ProbeKind::Erc20BalanceOf => {
            let Ok(bal) = erc20_abi::balanceOfCall::abi_decode_returns(raw) else {
                return false;
            };
            acc.balance_or_shares = Some(Known::Known(bal));
            true
        }
        ProbeKind::Erc721BalanceOf => {
            let Ok(count) = erc721_abi::balanceOfCall::abi_decode_returns(raw) else {
                return false;
            };
            acc.kind = DiscoveredPositionKind::ClmmNft;
            acc.balance_or_shares = Some(Known::Known(count));
            true
        }
        ProbeKind::ClmmPositionByTokenId => {
            let token_id = token_id_opt.unwrap_or(U256::ZERO);
            acc.kind = DiscoveredPositionKind::ClmmNft;
            if let Ok(p) = uni_v3_abi::positionsCall::abi_decode_returns(raw) {
                let obs = ClmmPositionObservation {
                    token_id,
                    token0: p.token0,
                    token1: p.token1,
                    tick_lower: p.tickLower.as_i32(),
                    tick_upper: p.tickUpper.as_i32(),
                    liquidity: p.liquidity,
                    tokens_owed0: p.tokensOwed0,
                    tokens_owed1: p.tokensOwed1,
                };
                acc.balance_or_shares = Some(Known::Known(U256::from(p.liquidity)));
                acc.clmm_detail = Some(Known::Known(obs));
                return true;
            }
            if let Ok(p) = solidly_cl_abi::positionsCall::abi_decode_returns(raw) {
                let obs = ClmmPositionObservation {
                    token_id,
                    token0: p.token0,
                    token1: p.token1,
                    tick_lower: p.tickLower.as_i32(),
                    tick_upper: p.tickUpper.as_i32(),
                    liquidity: p.liquidity,
                    tokens_owed0: p.tokensOwed0,
                    tokens_owed1: p.tokensOwed1,
                };
                acc.balance_or_shares = Some(Known::Known(U256::from(p.liquidity)));
                acc.clmm_detail = Some(Known::Known(obs));
                return true;
            }
            false
        }
        ProbeKind::Erc4626Valuation => {
            acc.kind = DiscoveredPositionKind::VaultShares;
            if sel == Some(erc4626_abi::totalAssetsCall::SELECTOR.as_slice()) {
                let Ok(val) = erc4626_abi::totalAssetsCall::abi_decode_returns(raw) else {
                    return false;
                };
                acc.vault_total_assets = Some(val);
                return true;
            }
            if sel == Some(erc20_abi::totalSupplyCall::SELECTOR.as_slice()) {
                let Ok(val) = erc20_abi::totalSupplyCall::abi_decode_returns(raw) else {
                    return false;
                };
                acc.vault_total_supply = Some(val);
                return true;
            }
            if let Ok(val) = erc4626_abi::convertToAssetsCall::abi_decode_returns(raw) {
                acc.exchange_rate_e18 = Some(Known::Known(val));
                return true;
            }
            false
        }
        ProbeKind::BeefyPricePerFullShare => {
            acc.kind = DiscoveredPositionKind::VaultShares;
            let Ok(rate) = beefy_v7_abi::getPricePerFullShareCall::abi_decode_returns(raw) else {
                return false;
            };
            acc.exchange_rate_e18 = Some(Known::Known(rate));
            true
        }
        ProbeKind::AaveAccountData => {
            acc.kind = DiscoveredPositionKind::LendingAccount;
            let Ok(d) = aave_v3_abi::getUserAccountDataCall::abi_decode_returns(raw) else {
                return false;
            };
            acc.balance_or_shares = Some(Known::Known(d.totalCollateralBase));
            acc.debt_amount = Some(Known::Known(d.totalDebtBase));
            acc.lending_detail = Some(Known::Known(LendingAccountObservation {
                total_collateral_base: d.totalCollateralBase,
                total_debt_base: d.totalDebtBase,
                available_borrows_base: d.availableBorrowsBase,
                health_factor_wad: d.healthFactor,
            }));
            true
        }
        ProbeKind::AaveV4SpokeAccountData => {
            acc.kind = DiscoveredPositionKind::LendingAccount;
            let Ok(d) = aave_v4_abi::getUserAccountDataCall::abi_decode_returns(raw) else {
                return false;
            };
            let total_debt_base = d.total_debt_value_unscaled_ceil();
            acc.balance_or_shares = Some(Known::Known(d.totalCollateralValue));
            acc.debt_amount = Some(Known::Known(total_debt_base));
            acc.lending_detail = Some(Known::Known(LendingAccountObservation {
                total_collateral_base: d.totalCollateralValue,
                total_debt_base,
                available_borrows_base: U256::ZERO,
                health_factor_wad: d.healthFactor,
            }));
            true
        }
        ProbeKind::MoonwellAccountLiquidity => {
            acc.kind = DiscoveredPositionKind::LendingAccount;
            let Ok(d) = moonwell_abi::getAccountLiquidityCall::abi_decode_returns(raw) else {
                return false;
            };
            // Compound-v2 Comptroller returns `err != 0` on oracle/price failure: fail closed!
            if !d.err.is_zero() {
                return false;
            }
            // `liquidity` is excess borrow capacity (NOT total collateral) and `shortfall` is
            // underwater deficit (NOT total debt). Record them strictly in `lending_detail` and
            // never misreport borrow capacity as collateral balance!
            acc.lending_detail = Some(Known::Known(LendingAccountObservation {
                total_collateral_base: U256::ZERO,
                total_debt_base: d.shortfall,
                available_borrows_base: d.liquidity,
                health_factor_wad: if d.shortfall.is_zero() {
                    U256::MAX
                } else {
                    U256::ZERO
                },
            }));
            acc.debt_amount = Some(Known::Known(d.shortfall));
            acc.balance_or_shares = Some(if d.liquidity.is_zero() && d.shortfall.is_zero() {
                Known::Known(U256::ZERO)
            } else {
                Known::Unsupported(UnsupportedReason::ProtocolUnsupported)
            });
            true
        }
        ProbeKind::MoonwellMTokenState => {
            acc.kind = DiscoveredPositionKind::LendingMarket;
            if sel == Some(moonwell_abi::exchangeRateStoredCall::SELECTOR.as_slice()) {
                let Ok(rate) = moonwell_abi::exchangeRateStoredCall::abi_decode_returns(raw) else {
                    return false;
                };
                acc.exchange_rate_e18 = Some(Known::Known(rate));
                return true;
            }
            if sel == Some(moonwell_abi::borrowBalanceStoredCall::SELECTOR.as_slice()) {
                let Ok(debt) = moonwell_abi::borrowBalanceStoredCall::abi_decode_returns(raw)
                else {
                    return false;
                };
                acc.debt_amount = Some(Known::Known(debt));
                return true;
            }
            false
        }
        ProbeKind::GaugePositionAndRewards => {
            acc.kind = DiscoveredPositionKind::StakedGauge;
            let Ok(earned) = solidly_v2_abi::earnedCall::abi_decode_returns(raw) else {
                return false;
            };
            acc.claimable_rewards = Some(Known::Known(earned));
            true
        }
        ProbeKind::LiquidStakingExchangeRate => {
            let Ok(rate) = tier2_abi::stEthPerTokenCall::abi_decode_returns(raw) else {
                return false;
            };
            acc.exchange_rate_e18 = Some(Known::Known(rate));
            true
        }
        ProbeKind::CurveVirtualPrice => {
            let Ok(vp) = tier2_abi::get_virtual_priceCall::abi_decode_returns(raw) else {
                return false;
            };
            acc.exchange_rate_e18 = Some(Known::Known(vp));
            true
        }
        ProbeKind::SpectraPrincipalSnapshot => {
            acc.kind = DiscoveredPositionKind::YieldToken;
            if sel == Some(spectra_abi::getIBTRateCall::SELECTOR.as_slice()) {
                let Ok(rate) = spectra_abi::getIBTRateCall::abi_decode_returns(raw) else {
                    return false;
                };
                acc.exchange_rate_e18 = Some(Known::Known(rate));
                return true;
            }
            spectra_abi::maturityCall::abi_decode_returns(raw).is_ok()
        }
        ProbeKind::PendleMarketSnapshot => {
            acc.kind = DiscoveredPositionKind::YieldToken;
            if sel == Some(pendle_abi::expiryCall::SELECTOR.as_slice()) {
                return pendle_abi::expiryCall::abi_decode_returns(raw).is_ok();
            }
            pendle_abi::readTokensCall::abi_decode_returns(raw).is_ok()
        }
        ProbeKind::MakinaMachineSnapshot => {
            acc.kind = DiscoveredPositionKind::MakinaVault;
            if sel == Some(makina_abi::lastTotalAumCall::SELECTOR.as_slice()) {
                return makina_abi::lastTotalAumCall::abi_decode_returns(raw).is_ok();
            }
            makina_abi::shareTokenCall::abi_decode_returns(raw).is_ok()
        }
        ProbeKind::MakinaSecurityModuleSnapshot => {
            acc.kind = DiscoveredPositionKind::MakinaVault;
            makina_sm_abi::cooldownDurationCall::abi_decode_returns(raw).is_ok()
        }
        ProbeKind::MorphoMarketPosition => {
            acc.kind = DiscoveredPositionKind::MorphoMarket;
            let Ok(p) = tier2_abi::positionCall::abi_decode_returns(raw) else {
                return false;
            };
            acc.balance_or_shares = Some(Known::Known(p.supplyShares));
            acc.debt_amount = Some(Known::Known(U256::from(p.borrowShares)));
            // Preserve `p.collateral` alongside `borrowShares` & `supplyShares` so collateral-only
            // and collateral+borrow Morpho Blue positions never vanish!
            acc.lending_detail = Some(Known::Known(LendingAccountObservation {
                total_collateral_base: U256::from(p.collateral),
                total_debt_base: U256::from(p.borrowShares),
                available_borrows_base: p.supplyShares,
                health_factor_wad: if p.borrowShares == 0 {
                    U256::MAX
                } else {
                    U256::ZERO
                },
            }));
            true
        }
        ProbeKind::BeefyClmPreviewWithdraw => {
            acc.kind = DiscoveredPositionKind::VaultShares;
            beefy_clm_abi::previewWithdrawCall::abi_decode_returns(raw).is_ok()
        }
        ProbeKind::AaveV3UserReserveData => {
            acc.kind = DiscoveredPositionKind::LendingMarket;
            let Ok(d) = aave_v3_abi::getUserReserveDataCall::abi_decode_returns(raw) else {
                return false;
            };
            acc.balance_or_shares = Some(Known::Known(d.currentATokenBalance));
            acc.debt_amount = Some(Known::Known(
                d.currentStableDebt.saturating_add(d.currentVariableDebt),
            ));
            true
        }
        ProbeKind::AaveV4SpokePosition => {
            acc.kind = DiscoveredPositionKind::LendingMarket;
            let Ok(d) = aave_v4_abi::getUserPositionCall::abi_decode_returns(raw) else {
                return false;
            };
            acc.balance_or_shares = Some(Known::Known(U256::from(d.suppliedShares)));
            acc.debt_amount = Some(Known::Known(
                U256::from(d.drawnShares).saturating_add(U256::from(d.premiumShares)),
            ));
            true
        }
        ProbeKind::AaveV4RiskPremium => {
            acc.kind = DiscoveredPositionKind::LendingAccount;
            aave_v4_abi::getUserLastRiskPremiumCall::abi_decode_returns(raw).is_ok()
        }
        ProbeKind::MoonwellRewardsOwed => {
            acc.kind = DiscoveredPositionKind::LendingMarket;
            if let Ok(payload) =
                moonwell_abi::getOutstandingRewardsForUserCall::abi_decode_returns(raw)
            {
                acc.claimable_rewards = Some(if payload.is_empty() {
                    Known::Known(U256::ZERO)
                } else {
                    Known::Unsupported(UnsupportedReason::ProtocolUnsupported)
                });
                return true;
            }
            false
        }
        ProbeKind::UniV4PoolState => {
            acc.kind = DiscoveredPositionKind::ClmmNft;
            if sel == Some(uni_v4_abi::getSlot0Call::SELECTOR.as_slice()) {
                return uni_v4_abi::getSlot0Call::abi_decode_returns(raw).is_ok();
            }
            if sel == Some(uni_v4_abi::getLiquidityCall::SELECTOR.as_slice()) {
                let Ok(liq) = uni_v4_abi::getLiquidityCall::abi_decode_returns(raw) else {
                    return false;
                };
                acc.balance_or_shares = Some(Known::Known(U256::from(liq)));
                return true;
            }
            false
        }
        ProbeKind::UniV4PositionInfo => {
            acc.kind = DiscoveredPositionKind::ClmmNft;
            uni_v4_abi::getPoolAndPositionInfoCall::abi_decode_returns(raw).is_ok()
        }
        ProbeKind::FactoryEnumeration => {
            solidly_v2_abi::poolFactoriesCall::abi_decode_returns(raw).is_ok()
        }
    }
}

fn is_verified_clmm_nfpm(registry: &ContractRegistry, chain_id: ChainId, address: Address) -> bool {
    registry
        .get_by_address(chain_id, address)
        .is_some_and(|vc| {
            matches!(
                vc.archetype,
                ProtocolArchetype::ClmmV3 | ProtocolArchetype::ClmmSolidly
            ) && vc.id.as_str().contains("nfpm")
        })
}

fn build_unavailable_positions(
    probes: &[MulticallProbeCall],
    footprint: &WalletLogFootprint,
    reason: &UnavailableReason,
    nft_probe_token_ids: &BTreeMap<usize, U256>,
) -> Vec<DiscoveredPosition> {
    let mut seen_keys: BTreeSet<(Address, Option<U256>)> = BTreeSet::new();
    let mut out = Vec::new();
    for (idx, probe) in probes.iter().enumerate() {
        let tid = nft_probe_token_ids.get(&idx).copied();
        let touched = tid.map_or_else(
            || {
                footprint
                    .touched_contracts
                    .get(&probe.target)
                    .map(|&(_, f, l)| (f, l))
            },
            |token_id| {
                footprint
                    .nft_holdings
                    .get(&(probe.target, token_id))
                    .map(|&(_, _, f, l)| (f, l))
            },
        );
        // Report unavailable for every contract the wallet interacted with (or primary balance probes).
        if touched.is_none()
            && !matches!(
                probe.kind,
                ProbeKind::Erc20BalanceOf
                    | ProbeKind::AaveAccountData
                    | ProbeKind::AaveV4SpokeAccountData
                    | ProbeKind::ClmmPositionByTokenId
            )
        {
            continue;
        }
        if !seen_keys.insert((probe.target, tid)) {
            continue;
        }
        out.push(DiscoveredPosition {
            protocol: probe.protocol,
            contract: probe.target,
            kind: default_kind_for_probe(probe.kind),
            status: PositionActivityStatus::Unverified,
            balance_or_shares: Known::Unavailable(reason.clone()),
            debt_amount: None,
            claimable_rewards: None,
            exchange_rate_e18: None,
            clmm_detail: None,
            lending_detail: None,
            yield_tag: probe.yield_tag,
            first_seen_block: touched.map(|b| b.0),
            last_seen_block: touched.map(|b| b.1),
        });
    }
    out
}

fn append_extra_wallet_log_filters(filters: &mut Vec<LogTopicFilterSpec>) {
    let extras = [
        LogTopicFilterSpec {
            protocol: ProtocolId::MetaMorpho,
            event_name: "ERC4626.Deposit",
            topic0: erc4626_abi::Deposit::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic2,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::MetaMorpho,
            event_name: "ERC4626.Withdraw",
            topic0: erc4626_abi::Withdraw::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic3,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::Weth,
            event_name: "WETH9.Deposit",
            topic0: weth_abi::Deposit::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic1,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::Weth,
            event_name: "WETH9.Withdrawal",
            topic0: weth_abi::Withdrawal::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic1,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::UniswapV2,
            event_name: "UniswapV2.Swap",
            topic0: uni_v2_abi::Swap::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic1OrTopic2,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::AerodromeV2,
            event_name: "SolidlyV2.Swap",
            topic0: solidly_v2_abi::Swap::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic1OrTopic2,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::UniswapV3,
            event_name: "UniswapV3.Swap",
            topic0: uni_v3_abi::Swap::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic1OrTopic2,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::UniswapV4,
            event_name: "UniswapV4.Swap",
            topic0: uni_v4_abi::Swap::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic2,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::CurveStableSwapNg,
            event_name: "Curve.TokenExchange",
            topic0: tier2_abi::TokenExchange::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic1,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::CurveStableSwapNg,
            event_name: "Curve.TokenExchangeUnderlying",
            topic0: curve_ng_ext::TokenExchangeUnderlying::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic1,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::AerodromeV2,
            event_name: "SolidlyGauge.Withdraw",
            topic0: solidly_v2_abi::Withdraw::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic1,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::AerodromeV2,
            event_name: "SolidlyGauge.ClaimRewards",
            topic0: rewards_ext::ClaimRewards::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic1,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::AaveV4,
            event_name: "AaveV4.Withdraw",
            topic0: aave_v4_abi::Withdraw::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic3,
        },
        LogTopicFilterSpec {
            protocol: ProtocolId::BeefyClm,
            event_name: "BeefyCLM.Withdraw",
            topic0: beefy_clm_abi::Withdraw::SIGNATURE_HASH,
            owner_slot: OwnerTopicSlot::Topic1,
        },
    ];
    for extra in extras {
        if !filters
            .iter()
            .any(|f| f.topic0 == extra.topic0 && f.owner_slot == extra.owner_slot)
        {
            filters.push(extra);
        }
    }
}

fn push_unique(list: &mut Vec<B256>, val: B256) {
    if !list.contains(&val) {
        list.push(val);
    }
}

fn compute_topic_set_hash(filters: &[LogTopicFilterSpec]) -> B256 {
    let mut sorted: Vec<B256> = filters.iter().map(|f| f.topic0).collect();
    sorted.sort_unstable();
    sorted.dedup();
    let mut hasher = blake3::Hasher::new();
    for topic in sorted {
        hasher.update(topic.as_slice());
    }
    B256::from_slice(hasher.finalize().as_bytes())
}

fn topic_to_address(topic: Option<B256>) -> Option<Address> {
    let t = topic?;
    let slice = t.as_slice().get(12..32)?;
    Some(Address::from_slice(slice))
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal normalized event log decoder constructing DiscoveredInteraction"
)]
#[expect(
    clippy::too_many_lines,
    reason = "closed exhaustive decoder across ERC-20/721/4626, Aave, and Solidly Gauge lifecycle events"
)]
fn decode_wallet_interaction(
    owner: Address,
    block_number: u64,
    tx_index: u64,
    log_index: u64,
    emitter: Address,
    protocol: ProtocolId,
    event_name: &'static str,
    log: &Log,
) -> DiscoveredInteraction {
    let tx_hash = log.transaction_hash.unwrap_or(B256::ZERO);
    let topic0 = log.topics().first().copied().unwrap_or(B256::ZERO);
    let data = log.data();

    // 1. ERC-20 vs ERC-721 Transfer
    if topic0 == erc20_abi::Transfer::SIGNATURE_HASH {
        let from_addr = topic_to_address(log.topics().get(1).copied());
        let to_addr = topic_to_address(log.topics().get(2).copied());
        let direction = if to_addr == Some(owner) && from_addr != Some(owner) {
            InteractionDirection::Inflow
        } else if from_addr == Some(owner) && to_addr != Some(owner) {
            InteractionDirection::Outflow
        } else {
            InteractionDirection::Neutral
        };
        if log.topics().len() == 4 {
            let token_id = log.topics().get(3).map(|t| U256::from_be_bytes(t.0));
            return DiscoveredInteraction {
                block_number,
                tx_hash,
                tx_index,
                log_index,
                emitter,
                protocol,
                event_name: "ERC721.Transfer",
                direction,
                asset: emitter,
                amount: U256::ZERO,
                token_id,
            };
        }
        let amount = erc20_abi::Transfer::decode_log_data(data).map_or(U256::ZERO, |ev| ev.value);
        return DiscoveredInteraction {
            block_number,
            tx_hash,
            tx_index,
            log_index,
            emitter,
            protocol,
            event_name: "ERC20.Transfer",
            direction,
            asset: emitter,
            amount,
            token_id: None,
        };
    }

    // 2. ERC-4626 Deposit / Withdraw — internal protocol activity (NEVER external cashflow,
    //    and `amount` is denominated in vault `shares`, NEVER `ev.assets` under `emitter`!) (`M13`).
    if topic0 == erc4626_abi::Deposit::SIGNATURE_HASH
        && let Ok(ev) = erc4626_abi::Deposit::decode_log_data(data)
    {
        return DiscoveredInteraction {
            block_number,
            tx_hash,
            tx_index,
            log_index,
            emitter,
            protocol,
            event_name,
            direction: InteractionDirection::Neutral,
            asset: emitter,
            amount: ev.shares,
            token_id: None,
        };
    }
    if topic0 == erc4626_abi::Withdraw::SIGNATURE_HASH
        && let Ok(ev) = erc4626_abi::Withdraw::decode_log_data(data)
    {
        return DiscoveredInteraction {
            block_number,
            tx_hash,
            tx_index,
            log_index,
            emitter,
            protocol,
            event_name,
            direction: InteractionDirection::Neutral,
            asset: emitter,
            amount: ev.shares,
            token_id: None,
        };
    }

    // 3. Aave v3 Supply / Withdraw / Borrow / Repay — internal lending protocol lifecycle (`M13`).
    if topic0 == aave_v3_abi::Supply::SIGNATURE_HASH
        && let Ok(ev) = aave_v3_abi::Supply::decode_log_data(data)
    {
        let reserve = topic_to_address(log.topics().get(1).copied()).unwrap_or(emitter);
        return DiscoveredInteraction {
            block_number,
            tx_hash,
            tx_index,
            log_index,
            emitter,
            protocol,
            event_name,
            direction: InteractionDirection::Neutral,
            asset: reserve,
            amount: ev.amount,
            token_id: None,
        };
    }
    if topic0 == aave_v3_abi::Withdraw::SIGNATURE_HASH
        && let Ok(ev) = aave_v3_abi::Withdraw::decode_log_data(data)
    {
        let reserve = topic_to_address(log.topics().get(1).copied()).unwrap_or(emitter);
        return DiscoveredInteraction {
            block_number,
            tx_hash,
            tx_index,
            log_index,
            emitter,
            protocol,
            event_name,
            direction: InteractionDirection::Neutral,
            asset: reserve,
            amount: ev.amount,
            token_id: None,
        };
    }
    if topic0 == aave_v3_abi::Borrow::SIGNATURE_HASH
        && let Ok(ev) = aave_v3_abi::Borrow::decode_log_data(data)
    {
        let reserve = topic_to_address(log.topics().get(1).copied()).unwrap_or(emitter);
        return DiscoveredInteraction {
            block_number,
            tx_hash,
            tx_index,
            log_index,
            emitter,
            protocol,
            event_name,
            direction: InteractionDirection::Neutral,
            asset: reserve,
            amount: ev.amount,
            token_id: None,
        };
    }
    if topic0 == aave_v3_abi::Repay::SIGNATURE_HASH
        && let Ok(ev) = aave_v3_abi::Repay::decode_log_data(data)
    {
        let reserve = topic_to_address(log.topics().get(1).copied()).unwrap_or(emitter);
        return DiscoveredInteraction {
            block_number,
            tx_hash,
            tx_index,
            log_index,
            emitter,
            protocol,
            event_name,
            direction: InteractionDirection::Neutral,
            asset: reserve,
            amount: ev.amount,
            token_id: None,
        };
    }

    // 4. Solidly Gauge Deposit / Withdraw / ClaimRewards — internal staking/yield lifecycle (`M13`).
    if topic0 == solidly_v2_abi::Deposit::SIGNATURE_HASH
        && let Ok(ev) = solidly_v2_abi::Deposit::decode_log_data(data)
    {
        return DiscoveredInteraction {
            block_number,
            tx_hash,
            tx_index,
            log_index,
            emitter,
            protocol,
            event_name,
            direction: InteractionDirection::Neutral,
            asset: emitter,
            amount: ev.amount,
            token_id: None,
        };
    }
    if topic0 == solidly_v2_abi::Withdraw::SIGNATURE_HASH
        && let Ok(ev) = solidly_v2_abi::Withdraw::decode_log_data(data)
    {
        return DiscoveredInteraction {
            block_number,
            tx_hash,
            tx_index,
            log_index,
            emitter,
            protocol,
            event_name,
            direction: InteractionDirection::Neutral,
            asset: emitter,
            amount: ev.amount,
            token_id: None,
        };
    }
    if topic0 == rewards_ext::ClaimRewards::SIGNATURE_HASH
        && let Ok(ev) = rewards_ext::ClaimRewards::decode_log_data(data)
    {
        return DiscoveredInteraction {
            block_number,
            tx_hash,
            tx_index,
            log_index,
            emitter,
            protocol,
            event_name,
            direction: InteractionDirection::Neutral,
            asset: emitter,
            amount: ev.amount,
            token_id: None,
        };
    }

    // 5. WETH9 Deposit / Withdrawal — explicit wrap/unwrap events (`R3-M6`).
    if topic0 == weth_abi::Deposit::SIGNATURE_HASH
        && let Ok(ev) = weth_abi::Deposit::decode_log_data(data)
    {
        return DiscoveredInteraction {
            block_number,
            tx_hash,
            tx_index,
            log_index,
            emitter,
            protocol,
            event_name,
            direction: InteractionDirection::Neutral,
            asset: emitter,
            amount: ev.wad,
            token_id: None,
        };
    }
    if topic0 == weth_abi::Withdrawal::SIGNATURE_HASH
        && let Ok(ev) = weth_abi::Withdrawal::decode_log_data(data)
    {
        return DiscoveredInteraction {
            block_number,
            tx_hash,
            tx_index,
            log_index,
            emitter,
            protocol,
            event_name,
            direction: InteractionDirection::Neutral,
            asset: emitter,
            amount: ev.wad,
            token_id: None,
        };
    }
    if is_dex_swap_topic(topic0) {
        return DiscoveredInteraction {
            block_number,
            tx_hash,
            tx_index,
            log_index,
            emitter,
            protocol,
            event_name,
            direction: InteractionDirection::Neutral,
            asset: emitter,
            amount: U256::ZERO,
            token_id: None,
        };
    }

    // Generic fallback for remaining lifecycle events (Makina, Pendle, Spectra, Aave v4, Beefy CLM).
    let first_word_amount = data.data.get(..32).map_or(U256::ZERO, U256::from_be_slice);
    DiscoveredInteraction {
        block_number,
        tx_hash,
        tx_index,
        log_index,
        emitter,
        protocol,
        event_name,
        direction: InteractionDirection::Neutral,
        asset: emitter,
        amount: first_word_amount,
        token_id: None,
    }
}

fn is_dex_swap_topic(topic0: B256) -> bool {
    topic0 == uni_v2_abi::Swap::SIGNATURE_HASH
        || topic0 == solidly_v2_abi::Swap::SIGNATURE_HASH
        || topic0 == uni_v3_abi::Swap::SIGNATURE_HASH
        || topic0 == uni_v4_abi::Swap::SIGNATURE_HASH
        || topic0 == tier2_abi::TokenExchange::SIGNATURE_HASH
        || topic0 == curve_ng_ext::TokenExchangeUnderlying::SIGNATURE_HASH
        || topic0 == balancer_ext::Swap::SIGNATURE_HASH
        || topic0 == tier2_abi::Swap::SIGNATURE_HASH
}

fn is_dex_swap_event_name(name: &str) -> bool {
    matches!(
        name,
        "UniswapV2.Swap"
            | "SolidlyV2.Swap"
            | "UniswapV3.Swap"
            | "UniswapV4.Swap"
            | "Curve.TokenExchange"
            | "Curve.TokenExchangeUnderlying"
            | "BalancerV2.Swap"
            | "BalancerV3.Swap"
    )
}

fn all_dex_swap_topic0s() -> Vec<B256> {
    vec![
        uni_v2_abi::Swap::SIGNATURE_HASH,
        solidly_v2_abi::Swap::SIGNATURE_HASH,
        uni_v3_abi::Swap::SIGNATURE_HASH,
        uni_v4_abi::Swap::SIGNATURE_HASH,
        tier2_abi::TokenExchange::SIGNATURE_HASH,
        curve_ng_ext::TokenExchangeUnderlying::SIGNATURE_HASH,
        balancer_ext::Swap::SIGNATURE_HASH,
        tier2_abi::Swap::SIGNATURE_HASH,
    ]
}

/// What the contracts among `requests` return that our manifest knows. The others come from logs.
/// All the calls return one address.
fn known_contracts(
    registry: &ContractRegistry,
    chain: Chain,
    requests: &[MulticallRequest],
) -> KnownReplies {
    let mut known = KnownReplies::new();
    for request in requests {
        if let Some(&function) = request.call_data.first_chunk::<4>()
            && registry
                .get_by_address(chain.chain_id(), request.target)
                .is_some()
        {
            known.insert(request.target, function, 32);
        }
    }
    known
}

async fn resolve_erc4626_underlying_assets(
    client: &ErpcClient,
    registry: &ContractRegistry,
    pin_header: &SnapshotHeader,
    deduped: &BTreeMap<(u64, u64, u64), Log>,
) -> Result<BTreeMap<Address, Address>, IndexerError> {
    let mut vaults: BTreeSet<Address> = BTreeSet::new();
    for log in deduped.values() {
        let Some(&topic0) = log.topics().first() else {
            continue;
        };
        if topic0 == erc4626_abi::Deposit::SIGNATURE_HASH
            || topic0 == erc4626_abi::Withdraw::SIGNATURE_HASH
        {
            vaults.insert(log.address());
        }
    }
    if vaults.is_empty() {
        return Ok(BTreeMap::new());
    }

    let vault_list: Vec<Address> = vaults.into_iter().collect();
    let reqs: Vec<MulticallRequest> = vault_list
        .iter()
        .map(|&vault| MulticallRequest {
            target: vault,
            call_data: erc4626_abi::assetCall {}.abi_encode().into(),
            failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
        })
        .collect();

    // Without the `asset()` address a deposit's transfer counts as an external cashflow, so only
    // the node's own answer may leave it out.
    let known = known_contracts(registry, pin_header.chain, &reqs);
    let results = match client
        .multicall3_pinned_retrying_known(pin_header, &reqs, &known)
        .await
    {
        Ok(batch_results) => batch_results,
        Err(err) if err.is_chain_answer() => return Ok(BTreeMap::new()),
        Err(err) => return Err(IndexerError::Rpc(err)),
    };

    let mut resolved = BTreeMap::new();
    for (vault, res) in vault_list.into_iter().zip(results.iter()) {
        if res.succeeded
            && let Ok(asset) = erc4626_abi::assetCall::abi_decode_returns(res.return_data.as_ref())
            && asset != Address::ZERO
        {
            resolved.insert(vault, asset);
        }
    }
    Ok(resolved)
}

#[derive(Default)]
struct ResolvedDexSwapTokens {
    /// Pair `(token0, token1)` resolved via pinned `token0()` / `token1()` (`UniV2`/`Solidly`/`UniV3`/`AeroCL`).
    pair_tokens: BTreeMap<Address, (Address, Address)>,
    /// Curve `coins(i)` resolved via pinned `Multicall3` keyed by `(pool, coin_index)`.
    curve_coins: BTreeMap<(Address, u128), Address>,
    /// Curve `underlying_coins(i)` resolved via pinned `Multicall3` keyed by `(pool, coin_index)`.
    curve_underlying_coins: BTreeMap<(Address, u128), Address>,
}

async fn resolve_dex_swap_tokens<'a, I>(
    client: &ErpcClient,
    registry: &ContractRegistry,
    pin_header: &SnapshotHeader,
    logs: I,
) -> Result<ResolvedDexSwapTokens, IndexerError>
where
    I: IntoIterator<Item = &'a Log>,
{
    let mut pair_pools: BTreeSet<Address> = BTreeSet::new();
    let mut curve_coin_keys: BTreeSet<(Address, u128)> = BTreeSet::new();
    let mut curve_underlying_keys: BTreeSet<(Address, u128)> = BTreeSet::new();

    for log in logs {
        let Some(&topic0) = log.topics().first() else {
            continue;
        };
        let emitter = log.address();
        if topic0 == uni_v2_abi::Swap::SIGNATURE_HASH
            || topic0 == solidly_v2_abi::Swap::SIGNATURE_HASH
            || topic0 == uni_v3_abi::Swap::SIGNATURE_HASH
        {
            pair_pools.insert(emitter);
        } else if topic0 == tier2_abi::TokenExchange::SIGNATURE_HASH
            && let Ok(ev) = tier2_abi::TokenExchange::decode_log_data(log.data())
            && let (Ok(sold_i), Ok(bought_i)) =
                (u128::try_from(ev.sold_id), u128::try_from(ev.bought_id))
        {
            curve_coin_keys.insert((emitter, sold_i));
            curve_coin_keys.insert((emitter, bought_i));
        } else if topic0 == curve_ng_ext::TokenExchangeUnderlying::SIGNATURE_HASH
            && let Ok(ev) = curve_ng_ext::TokenExchangeUnderlying::decode_log_data(log.data())
            && let (Ok(sold_i), Ok(bought_i)) =
                (u128::try_from(ev.sold_id), u128::try_from(ev.bought_id))
        {
            curve_underlying_keys.insert((emitter, sold_i));
            curve_underlying_keys.insert((emitter, bought_i));
        }
    }

    if pair_pools.is_empty() && curve_coin_keys.is_empty() && curve_underlying_keys.is_empty() {
        return Ok(ResolvedDexSwapTokens::default());
    }

    let pair_list: Vec<Address> = pair_pools.into_iter().collect();
    let coin_list: Vec<(Address, u128)> = curve_coin_keys.into_iter().collect();
    let under_list: Vec<(Address, u128)> = curve_underlying_keys.into_iter().collect();

    let mut reqs = Vec::with_capacity(
        pair_list
            .len()
            .saturating_mul(2)
            .saturating_add(coin_list.len())
            .saturating_add(under_list.len()),
    );
    for &pool in &pair_list {
        reqs.push(MulticallRequest {
            target: pool,
            call_data: univ2_ext::token0Call {}.abi_encode().into(),
            failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
        });
        reqs.push(MulticallRequest {
            target: pool,
            call_data: univ2_ext::token1Call {}.abi_encode().into(),
            failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
        });
    }
    for &(pool, idx) in &coin_list {
        reqs.push(MulticallRequest {
            target: pool,
            call_data: curve_ng_ext::coinsCall { i: U256::from(idx) }
                .abi_encode()
                .into(),
            failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
        });
    }
    for &(pool, idx) in &under_list {
        reqs.push(MulticallRequest {
            target: pool,
            call_data: curve_ng_ext::underlying_coinsCall { i: U256::from(idx) }
                .abi_encode()
                .into(),
            failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
        });
    }

    // Without the pool's tokens both sides of a swap count as external cashflows, so only the
    // node's own answer may leave them out.
    let known = known_contracts(registry, pin_header.chain, &reqs);
    let batch_results = match client
        .multicall3_pinned_retrying_known(pin_header, &reqs, &known)
        .await
    {
        Ok(res_vec) => res_vec,
        Err(err) if err.is_chain_answer() => return Ok(ResolvedDexSwapTokens::default()),
        Err(err) => return Err(IndexerError::Rpc(err)),
    };

    Ok(decode_resolved_dex_swap_tokens(
        &pair_list,
        &coin_list,
        &under_list,
        &batch_results,
    ))
}

fn decode_resolved_dex_swap_tokens(
    pair_list: &[Address],
    coin_list: &[(Address, u128)],
    under_list: &[(Address, u128)],
    batch_results: &[MulticallResult],
) -> ResolvedDexSwapTokens {
    let mut out = ResolvedDexSwapTokens::default();
    let mut cursor: usize = 0;

    for &pool in pair_list {
        let r0 = batch_results.get(cursor);
        let r1 = batch_results.get(cursor.saturating_add(1));
        cursor = cursor.saturating_add(2);
        if let (Some(res0), Some(res1)) = (r0, r1)
            && res0.succeeded
            && res1.succeeded
            && let Ok(t0) = univ2_ext::token0Call::abi_decode_returns(res0.return_data.as_ref())
            && let Ok(t1) = univ2_ext::token1Call::abi_decode_returns(res1.return_data.as_ref())
            && t0 != Address::ZERO
            && t1 != Address::ZERO
            && t0 != t1
        {
            out.pair_tokens.insert(pool, (t0, t1));
        }
    }

    for &key in coin_list {
        if let Some(res) = batch_results.get(cursor)
            && res.succeeded
            && let Ok(coin) = curve_ng_ext::coinsCall::abi_decode_returns(res.return_data.as_ref())
            && coin != Address::ZERO
        {
            out.curve_coins.insert(key, coin);
        }
        cursor = cursor.saturating_add(1);
    }

    for &key in under_list {
        if let Some(res) = batch_results.get(cursor)
            && res.succeeded
            && let Ok(coin) =
                curve_ng_ext::underlying_coinsCall::abi_decode_returns(res.return_data.as_ref())
            && coin != Address::ZERO
        {
            out.curve_underlying_coins.insert(key, coin);
        }
        cursor = cursor.saturating_add(1);
    }

    out
}

#[derive(Default)]
struct TxTransferEndpoints {
    outflows: Vec<(Address, Address)>,
    inflows: Vec<(Address, Address)>,
}

impl TxTransferEndpoints {
    fn for_each_swap_counterparty(mut self, mut record: impl FnMut(Address)) {
        const DIRECT_SCAN_LIMIT: usize = 64;
        // Each counterparty gets a set of transaction keys, so a run of identical
        // outflows needs only one probe. Keep the direct scan when either side is small.
        if self.outflows.len() >= DIRECT_SCAN_LIMIT {
            self.outflows.dedup();
        }
        if self.outflows.len().min(self.inflows.len()) <= DIRECT_SCAN_LIMIT {
            for &(cp, token) in &self.outflows {
                if self
                    .inflows
                    .iter()
                    .any(|&(other, asset)| other == cp && asset != token)
                {
                    record(cp);
                }
            }
            return;
        }

        // Index each inflow at most once, stopping early on a hit. Some(token) means
        // the counterparty has sent only that asset so far. None means at least two
        // distinct assets, so one must differ from any outflow token.
        let mut inflow_tokens = BTreeMap::new();
        let mut unseen = self.inflows.iter();
        for &(cp, token) in &self.outflows {
            if inflow_tokens
                .get(&cp)
                .is_some_and(|&only| only != Some(token))
            {
                record(cp);
                continue;
            }
            for &(other, asset) in unseen.by_ref() {
                let only = inflow_tokens.entry(other).or_insert(Some(asset));
                if *only != Some(asset) {
                    *only = None;
                }
                if other == cp && asset != token {
                    record(cp);
                    break;
                }
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct CounterpartySwapBatch {
    request: LogScanRequest,
    members: Vec<(u64, Address)>,
}

fn build_counterparty_batch_from_members(
    chain: Chain,
    span_cap: u64,
    members: Vec<(u64, Address)>,
) -> CounterpartySwapBatch {
    let mut min_blk = u64::MAX;
    let mut max_blk = 0_u64;
    let mut addr_set: BTreeSet<Address> = BTreeSet::new();
    for &(blk, cp) in &members {
        min_blk = min_blk.min(blk);
        max_blk = max_blk.max(blk);
        addr_set.insert(cp);
    }
    let addresses: Vec<Address> = addr_set.into_iter().collect();
    let span_len = max_blk.saturating_sub(min_blk).saturating_add(1);
    let mut request = LogScanRequest::new(chain, min_blk, max_blk);
    request.initial_chunk_size = span_len.clamp(1, span_cap);
    request.addresses = addresses;
    request.topics[0] = Some(all_dex_swap_topic0s());
    CounterpartySwapBatch { request, members }
}

/// A batch can contain at most one gap wider than half the public scan limit.
/// Splitting there avoids downloading every intervening swap from a busy emitter.
/// Keep both reads multi-block so logs without block numbers remain ineligible.
fn counterparty_gap_split(members: &[(u64, Address)]) -> Option<(usize, u64)> {
    let first = members.first()?.0;
    let last = members.last()?.0;
    let half = MAX_COUNTERPARTY_SWAP_SPAN_BLOCKS / 2;
    if last.saturating_sub(first) <= half {
        return None;
    }
    let cut = members.partition_point(|&(block, _)| block.saturating_sub(first) <= half);
    let left = members.get(cut.checked_sub(1)?)?.0;
    let right = members.get(cut)?.0;
    (left > first && right < last && right.saturating_sub(left) > half).then_some((cut, left))
}

/// Coalesces `(block, counterparty)` DEX swap corroboration lookups into disjoint, compact
/// `(block_range, address_subset)` batches while retaining exact `members` for lossless
/// single-block fallback on [`RpcError::ChunkLimitExhausted`].
///
/// Consecutive sorted lookup blocks are grouped into spans of at most `max_span_blocks` (capped
/// at [`MAX_COUNTERPARTY_SWAP_SPAN_BLOCKS`]), never bridging wide gaps. Within each span, distinct
/// counterparty addresses are chunked to at most [`MAX_COUNTERPARTY_ADDRESSES_PER_BATCH`] and
/// trimmed to the tightest `[min_block, max_block]` where those addresses appear. Only one extra
/// request may be planned per scan. Other gaps can be skipped if the preceding batch can absorb
/// the prefix. The resulting block ranges or address sets remain disjoint, so every requested
/// `(block, counterparty)` pair is covered by exactly one batch.
fn build_counterparty_swap_scan_batches(
    chain: Chain,
    max_span_blocks: u64,
    lookups: &BTreeMap<(u64, Address), BTreeSet<TxLogKey>>,
) -> Vec<CounterpartySwapBatch> {
    if lookups.is_empty() {
        return Vec::new();
    }

    let span_cap = max_span_blocks.clamp(1, MAX_COUNTERPARTY_SWAP_SPAN_BLOCKS);

    let mut span_start: Option<u64> = None;
    let mut span_addr_blocks: BTreeMap<Address, Vec<u64>> = BTreeMap::new();
    let mut batches: Vec<CounterpartySwapBatch> = Vec::new();

    let mut used_extra_batch = false;
    let mut flush_span = |addr_blocks: &mut BTreeMap<Address, Vec<u64>>,
                          out: &mut Vec<CounterpartySwapBatch>| {
        if addr_blocks.is_empty() {
            return;
        }
        // Order counterparties by `(min_block, max_block, address)` so intra-span address chunks
        // keep tightly clustered block bounds while preserving disjoint address sets.
        let mut entries: Vec<(u64, u64, Address, Vec<u64>)> = core::mem::take(addr_blocks)
            .into_iter()
            .filter_map(|(addr, blks)| {
                let lo = *blks.first()?;
                let hi = *blks.last()?;
                Some((lo, hi, addr, blks))
            })
            .collect();
        entries.sort_unstable_by_key(|&(lo, hi, addr, _)| (lo, hi, addr));

        let mut iter = entries.into_iter();
        loop {
            let mut members: Vec<(u64, Address)> = Vec::new();
            let mut count: usize = 0;
            for (_, _, addr, blks) in iter.by_ref().take(MAX_COUNTERPARTY_ADDRESSES_PER_BATCH) {
                count = count.saturating_add(1);
                for blk in blks {
                    members.push((blk, addr));
                }
            }
            if count == 0 {
                break;
            }
            members.sort_unstable();
            if let Some((cut, prefix_end)) = counterparty_gap_split(&members) {
                // Only join adjacent ranges for the same emitter so we never query
                // a new height. Keep single-block reads separate for missing block numbers.
                if count == 1
                    && let Some(&(start, addr)) = members.first()
                    && let Some(prev) = out.last_mut()
                    && prev.request.addresses == [addr]
                    && prev.request.from_block < prev.request.to_block
                    && prev.request.to_block.checked_add(1) == Some(start)
                    && prefix_end.saturating_sub(prev.request.from_block)
                        < MAX_COUNTERPARTY_SWAP_SPAN_BLOCKS / 2
                {
                    let suffix = members.split_off(cut);
                    prev.members.extend(members);
                    prev.request.to_block = prefix_end;
                    prev.request.initial_chunk_size = prefix_end
                        .saturating_sub(prev.request.from_block)
                        .saturating_add(1);
                    members = suffix;
                } else if !used_extra_batch {
                    used_extra_batch = true;
                    let suffix = members.split_off(cut);
                    out.push(build_counterparty_batch_from_members(
                        chain, span_cap, members,
                    ));
                    members = suffix;
                }
            }
            out.push(build_counterparty_batch_from_members(
                chain, span_cap, members,
            ));
        }
    };

    for &(blk, cp) in lookups.keys() {
        if let Some(start) = span_start
            && blk.saturating_sub(start).saturating_add(1) > span_cap
        {
            flush_span(&mut span_addr_blocks, &mut batches);
            span_start = None;
        }
        if span_start.is_none() {
            span_start = Some(blk);
        }
        span_addr_blocks.entry(cp).or_default().push(blk);
    }
    flush_span(&mut span_addr_blocks, &mut batches);

    batches
}

/// Executes a coalesced [`CounterpartySwapBatch`] via [`ErpcClient::get_logs_adaptive`], falling
/// back cleanly whenever a single block exceeds the upstream per-response log limit
/// ([`RpcError::ChunkLimitExhausted`]):
/// - Excludes intervening unrequested blocks by partitioning `members` strictly around `block`.
/// - Splits multi-counterparty sets at `block` by halving addresses down to exact `(block, cp)`
///   queries so coalescing NEVER fails where individual `(block, counterparty)` lookups succeed.
async fn execute_counterparty_swap_batch(
    client: &ErpcClient,
    chain: Chain,
    span_cap: u64,
    initial: CounterpartySwapBatch,
    lookups: &BTreeMap<(u64, Address), BTreeSet<TxLogKey>>,
) -> Result<Vec<MatchedCounterpartyLog>, IndexerError> {
    let mut stack: Vec<CounterpartySwapBatch> = vec![initial];
    let mut out = Vec::new();

    while let Some(batch) = stack.pop() {
        let single_block = (batch.request.from_block == batch.request.to_block)
            .then_some(batch.request.from_block);
        match client.get_logs_adaptive(&batch.request).await {
            Ok(logs) => {
                // Keep only possible matches while other batches are in flight. Deduplicate
                // later in input order, so completion order never chooses the winning log.
                append_counterparty_matches(&mut out, logs, single_block, lookups);
            }
            Err(RpcError::ChunkLimitExhausted { block, detail }) => {
                let req_addr_count = batch.request.addresses.len();
                if batch.members.len() <= 1 {
                    return Err(IndexerError::Rpc(RpcError::ChunkLimitExhausted {
                        block,
                        detail,
                    }));
                }

                let mut left: Vec<(u64, Address)> = Vec::new();
                let mut at_hot: Vec<(u64, Address)> = Vec::new();
                let mut right: Vec<(u64, Address)> = Vec::new();
                for pair in batch.members {
                    match pair.0.cmp(&block) {
                        std::cmp::Ordering::Less => left.push(pair),
                        std::cmp::Ordering::Equal => at_hot.push(pair),
                        std::cmp::Ordering::Greater => right.push(pair),
                    }
                }

                // If `block` has only 1 counterparty and this request already queried ONLY that
                // single counterparty, the exact `(block, cp)` lookup itself exceeds the limit.
                if at_hot.len() == 1 && req_addr_count == 1 {
                    return Err(IndexerError::Rpc(RpcError::ChunkLimitExhausted {
                        block,
                        detail,
                    }));
                }

                // Strict progress guard: if `block` fell outside `[from_block, to_block]` (so all
                // members landed on one side), fall back directly to exact `(blk, cp)` pairs.
                if at_hot.is_empty() && (left.is_empty() || right.is_empty()) {
                    let all = if left.is_empty() { right } else { left };
                    for pair in all.into_iter().rev() {
                        stack.push(build_counterparty_batch_from_members(
                            chain,
                            span_cap,
                            vec![pair],
                        ));
                    }
                    continue;
                }

                // Push right -> at_hot -> left so LIFO stack evaluates chronologically.
                if !right.is_empty() {
                    stack.push(build_counterparty_batch_from_members(
                        chain, span_cap, right,
                    ));
                }
                if !at_hot.is_empty() {
                    if at_hot.len() > 1 && at_hot.len() >= req_addr_count {
                        let mid = at_hot.len() / 2;
                        let second_half = at_hot.split_off(mid);
                        stack.push(build_counterparty_batch_from_members(
                            chain,
                            span_cap,
                            second_half,
                        ));
                    }
                    stack.push(build_counterparty_batch_from_members(
                        chain, span_cap, at_hot,
                    ));
                }
                if !left.is_empty() {
                    stack.push(build_counterparty_batch_from_members(chain, span_cap, left));
                }
            }
            Err(err) => return Err(IndexerError::Rpc(err)),
        }
    }

    Ok(out)
}

struct MatchedCounterpartyLog {
    sort_key: (u64, Address, u64, u64),
    tx_key: TxLogKey,
    log: Log,
}

fn append_counterparty_matches(
    out: &mut Vec<MatchedCounterpartyLog>,
    logs: Vec<Log>,
    single_block: Option<u64>,
    lookups: &BTreeMap<(u64, Address), BTreeSet<TxLogKey>>,
) {
    for log in logs {
        if log.removed {
            continue;
        }
        let Some(log_blk) = log.block_number.or(single_block) else {
            continue;
        };
        let emitter = log.address();
        let Some(wanted_txs) = lookups.get(&(log_blk, emitter)) else {
            continue;
        };
        let tx_hash = log.transaction_hash.unwrap_or(B256::ZERO);
        let tx_idx = log.transaction_index.unwrap_or(0);
        let tx_key: TxLogKey = if tx_hash == B256::ZERO {
            (log_blk, B256::ZERO, tx_idx)
        } else {
            (log_blk, tx_hash, 0)
        };
        if !wanted_txs.contains(&tx_key) {
            continue;
        }
        let log_idx = log.log_index.unwrap_or(0);
        out.push(MatchedCounterpartyLog {
            sort_key: (log_blk, emitter, tx_idx, log_idx),
            tx_key,
            log,
        });
    }
}

fn collect_counterparty_swap_lookups(
    footprint: &WalletLogFootprint,
) -> BTreeMap<(u64, Address), BTreeSet<TxLogKey>> {
    // Opposing transfers require at least two interactions in the same block.
    // The scanner visits blocks in order. Unsorted inputs still take the full path.
    let logs = &footprint.interactions;
    if logs
        .windows(2)
        .take(16)
        .filter(|pair| matches!(pair, [a, b] if a.block_number == b.block_number))
        .count()
        <= 4
        && logs.is_sorted_by_key(|inter| inter.block_number)
    {
        let blocks = logs.chunk_by(|a, b| a.block_number == b.block_number);
        return collect_from_transfers(
            footprint,
            blocks
                .filter(|block| {
                    block.len() > 1
                        && [InteractionDirection::Inflow, InteractionDirection::Outflow]
                            .iter()
                            .all(|dir| {
                                block.iter().any(|i| {
                                    i.event_name == "ERC20.Transfer" && i.direction == *dir
                                })
                            })
                })
                .flatten(),
        );
    }
    collect_from_transfers(footprint, logs)
}

fn collect_from_transfers<'a>(
    footprint: &WalletLogFootprint,
    logs: impl IntoIterator<Item = &'a DiscoveredInteraction>,
) -> BTreeMap<(u64, Address), BTreeSet<TxLogKey>> {
    // Group non-zero wallet ERC-20 transfers by tx to find opposing-token same-counterparty pairs
    // that do not yet have a wallet-indexed Swap log (e.g. Balancer V2/V3 Vault.Swap).
    let mut tx_pairs: BTreeMap<TxLogKey, TxTransferEndpoints> = BTreeMap::new();
    for inter in logs {
        if inter.event_name != "ERC20.Transfer"
            || inter.amount.is_zero()
            || inter.direction == InteractionDirection::Neutral
        {
            continue;
        }
        let Some(meta) = footprint.erc20_transfer_meta.get(&(
            inter.block_number,
            inter.tx_index,
            inter.log_index,
        )) else {
            continue;
        };
        let tx_key = interaction_tx_key(inter);
        let entry = tx_pairs.entry(tx_key).or_default();
        match inter.direction {
            InteractionDirection::Outflow => {
                if let Some(cp) = meta.to.filter(|&a| a != Address::ZERO) {
                    entry.outflows.push((cp, inter.asset));
                }
            }
            InteractionDirection::Inflow => {
                if let Some(cp) = meta.from.filter(|&a| a != Address::ZERO) {
                    entry.inflows.push((cp, inter.asset));
                }
            }
            InteractionDirection::Neutral => {}
        }
    }

    let mut lookups: BTreeMap<(u64, Address), BTreeSet<TxLogKey>> = BTreeMap::new();
    for (tx_key, endpoints) in tx_pairs {
        if footprint.dex_swaps.contains_key(&tx_key) {
            continue;
        }
        endpoints.for_each_swap_counterparty(|cp| {
            lookups.entry((tx_key.0, cp)).or_default().insert(tx_key);
        });
    }
    lookups
}

async fn fetch_corroborating_counterparty_swaps(
    client: &ErpcClient,
    registry: &ContractRegistry,
    pin_header: &SnapshotHeader,
    chain: Chain,
    owner: Address,
    max_span_blocks: u64,
    footprint: &mut WalletLogFootprint,
) -> Result<(), IndexerError> {
    let lookups = collect_counterparty_swap_lookups(footprint);
    if lookups.is_empty() {
        return Ok(());
    }

    let span_cap = max_span_blocks.clamp(1, MAX_COUNTERPARTY_SWAP_SPAN_BLOCKS);
    let scan_batches = build_counterparty_swap_scan_batches(chain, span_cap, &lookups);
    let batch_results = run_bounded_indexed(
        8,
        scan_batches
            .into_iter()
            .map(|batch| execute_counterparty_swap_batch(client, chain, span_cap, batch, &lookups)),
    )
    .await?;

    let mut seen_log_ids: BTreeSet<(u64, u64, u64)> = BTreeSet::new();
    let mut matched_logs: Vec<MatchedCounterpartyLog> = Vec::new();
    for matched in batch_results.into_iter().flatten() {
        if let (Some(ti), Some(li)) = (matched.log.transaction_index, matched.log.log_index)
            && !seen_log_ids.insert((matched.tx_key.0, ti, li))
        {
            continue;
        }
        matched_logs.push(matched);
    }
    if matched_logs.is_empty() {
        return Ok(());
    }
    matched_logs.sort_by_key(|m| m.sort_key);

    let extra_tokens = resolve_dex_swap_tokens(
        client,
        registry,
        pin_header,
        matched_logs.iter().map(|m| &m.log),
    )
    .await?;
    for matched in matched_logs {
        if let Some(ev) =
            extract_dex_swap_evidence(owner, matched.log.address(), &matched.log, &extra_tokens)
        {
            footprint
                .dex_swaps
                .entry(matched.tx_key)
                .or_default()
                .push(ev);
        }
    }
    Ok(())
}

/// Validates swap `sender`/`recipient` consistency for `owner` and returns exact allowed
/// `(out_cp_primary, out_cp_alt, in_cp_primary, in_cp_alt)` counterparties (`R4-M3`).
fn resolve_swap_counterparties(
    owner: Address,
    emitter: Address,
    sender: Option<Address>,
    recipient: Option<Address>,
) -> Option<(Address, Option<Address>, Address, Option<Address>)> {
    if recipient == Some(owner) {
        let router = sender.filter(|&s| s != owner && s != emitter);
        return Some((emitter, router, emitter, None));
    }
    if let Some(router) = sender.filter(|&s| s != owner && s != emitter)
        && recipient == Some(router)
    {
        return Some((router, Some(emitter), router, None));
    }
    None
}

fn extract_dex_swap_evidence(
    owner: Address,
    emitter: Address,
    log: &Log,
    resolved: &ResolvedDexSwapTokens,
) -> Option<DexSwapEvidence> {
    let topic0 = *log.topics().first()?;
    extract_v2_v3_swap(owner, emitter, topic0, log, resolved)
        .or_else(|| extract_curve_balancer_swap(owner, emitter, topic0, log, resolved))
}

fn extract_v2_v3_swap(
    owner: Address,
    emitter: Address,
    topic0: B256,
    log: &Log,
    resolved: &ResolvedDexSwapTokens,
) -> Option<DexSwapEvidence> {
    let data = log.data();

    if topic0 == uni_v2_abi::Swap::SIGNATURE_HASH
        && let Ok(ev) = uni_v2_abi::Swap::decode_log_data(data)
    {
        let &(token0, token1) = resolved.pair_tokens.get(&emitter)?;
        let sender = topic_to_address(log.topics().get(1).copied());
        let recipient = topic_to_address(log.topics().get(2).copied());
        let (out_cp_primary, out_cp_alt, in_cp_primary, in_cp_alt) =
            resolve_swap_counterparties(owner, emitter, sender, recipient)?;
        let (token_in, token_out, amount_in, amount_out) = extract_v2_swap_leg(
            token0,
            token1,
            ev.amount0In,
            ev.amount1In,
            ev.amount0Out,
            ev.amount1Out,
        )?;
        return Some(DexSwapEvidence {
            emitter,
            out_cp_primary,
            out_cp_alt,
            in_cp_primary,
            in_cp_alt,
            token_in,
            token_out,
            amount_in,
            amount_out,
        });
    }
    if topic0 == solidly_v2_abi::Swap::SIGNATURE_HASH
        && let Ok(ev) = solidly_v2_abi::Swap::decode_log_data(data)
    {
        let &(token0, token1) = resolved.pair_tokens.get(&emitter)?;
        let sender = topic_to_address(log.topics().get(1).copied());
        let recipient = topic_to_address(log.topics().get(2).copied());
        let (out_cp_primary, out_cp_alt, in_cp_primary, in_cp_alt) =
            resolve_swap_counterparties(owner, emitter, sender, recipient)?;
        let (token_in, token_out, amount_in, amount_out) = extract_v2_swap_leg(
            token0,
            token1,
            ev.amount0In,
            ev.amount1In,
            ev.amount0Out,
            ev.amount1Out,
        )?;
        return Some(DexSwapEvidence {
            emitter,
            out_cp_primary,
            out_cp_alt,
            in_cp_primary,
            in_cp_alt,
            token_in,
            token_out,
            amount_in,
            amount_out,
        });
    }
    if topic0 == uni_v3_abi::Swap::SIGNATURE_HASH
        && let Ok(ev) = uni_v3_abi::Swap::decode_log_data(data)
    {
        let &(token0, token1) = resolved.pair_tokens.get(&emitter)?;
        let sender = topic_to_address(log.topics().get(1).copied());
        let recipient = topic_to_address(log.topics().get(2).copied());
        let (out_cp_primary, out_cp_alt, in_cp_primary, in_cp_alt) =
            resolve_swap_counterparties(owner, emitter, sender, recipient)?;
        // UniV3 / AeroCL: positive amount = sent into pool; negative = sent out of pool.
        let (token_in, token_out, amount_in, amount_out) =
            if ev.amount0.is_positive() && ev.amount1.is_negative() {
                (
                    token0,
                    token1,
                    ev.amount0.unsigned_abs(),
                    ev.amount1.unsigned_abs(),
                )
            } else if ev.amount1.is_positive() && ev.amount0.is_negative() {
                (
                    token1,
                    token0,
                    ev.amount1.unsigned_abs(),
                    ev.amount0.unsigned_abs(),
                )
            } else {
                return None;
            };
        return Some(DexSwapEvidence {
            emitter,
            out_cp_primary,
            out_cp_alt,
            in_cp_primary,
            in_cp_alt,
            token_in,
            token_out,
            amount_in,
            amount_out,
        });
    }
    // Note: Uniswap V4 `PoolManager.Swap` emits only `bytes32 poolId` without on-chain `(currency0,
    // currency1)` getter; fail closed (ZERO wildcard token suppression!) (`R4-M3`).
    None
}

fn extract_v2_swap_leg(
    token0: Address,
    token1: Address,
    amount0_in: U256,
    amount1_in: U256,
    amount0_out: U256,
    amount1_out: U256,
) -> Option<(Address, Address, U256, U256)> {
    if !amount0_in.is_zero()
        && amount1_in.is_zero()
        && amount0_out.is_zero()
        && !amount1_out.is_zero()
    {
        Some((token0, token1, amount0_in, amount1_out))
    } else if !amount1_in.is_zero()
        && amount0_in.is_zero()
        && amount1_out.is_zero()
        && !amount0_out.is_zero()
    {
        Some((token1, token0, amount1_in, amount0_out))
    } else {
        None
    }
}

/// Builds Curve `TokenExchange`/`TokenExchangeUnderlying` swap evidence strictly for direct
/// `buyer == owner` pool swaps (`out_cp == emitter` and `in_cp == emitter`, zero router/alt
/// wildcards!) because Curve's event omits `_receiver` (`R5-M4`).
fn build_curve_swap_evidence(
    owner: Address,
    emitter: Address,
    buyer: Option<Address>,
    token_in: Address,
    token_out: Address,
    amount_in: U256,
    amount_out: U256,
) -> Option<DexSwapEvidence> {
    if buyer != Some(owner)
        || amount_in.is_zero()
        || amount_out.is_zero()
        || token_in == Address::ZERO
        || token_out == Address::ZERO
        || token_in == token_out
    {
        return None;
    }
    Some(DexSwapEvidence {
        emitter,
        out_cp_primary: emitter,
        out_cp_alt: None,
        in_cp_primary: emitter,
        in_cp_alt: None,
        token_in,
        token_out,
        amount_in,
        amount_out,
    })
}

fn build_balancer_swap_evidence(
    emitter: Address,
    log: &Log,
    amount_in: U256,
    amount_out: U256,
) -> Option<DexSwapEvidence> {
    let token_in = topic_to_address(log.topics().get(2).copied())?;
    let token_out = topic_to_address(log.topics().get(3).copied())?;
    if amount_in.is_zero()
        || amount_out.is_zero()
        || token_in == Address::ZERO
        || token_out == Address::ZERO
        || token_in == token_out
    {
        return None;
    }
    Some(DexSwapEvidence {
        emitter,
        out_cp_primary: emitter,
        out_cp_alt: None,
        in_cp_primary: emitter,
        in_cp_alt: None,
        token_in,
        token_out,
        amount_in,
        amount_out,
    })
}

fn extract_curve_balancer_swap(
    owner: Address,
    emitter: Address,
    topic0: B256,
    log: &Log,
    resolved: &ResolvedDexSwapTokens,
) -> Option<DexSwapEvidence> {
    let data = log.data();

    if topic0 == tier2_abi::TokenExchange::SIGNATURE_HASH
        && let Ok(ev) = tier2_abi::TokenExchange::decode_log_data(data)
    {
        let buyer = topic_to_address(log.topics().get(1).copied());
        let sold_i = u128::try_from(ev.sold_id).ok()?;
        let bought_i = u128::try_from(ev.bought_id).ok()?;
        let token_in = *resolved.curve_coins.get(&(emitter, sold_i))?;
        let token_out = *resolved.curve_coins.get(&(emitter, bought_i))?;
        return build_curve_swap_evidence(
            owner,
            emitter,
            buyer,
            token_in,
            token_out,
            ev.tokens_sold,
            ev.tokens_bought,
        );
    }
    if topic0 == curve_ng_ext::TokenExchangeUnderlying::SIGNATURE_HASH
        && let Ok(ev) = curve_ng_ext::TokenExchangeUnderlying::decode_log_data(data)
    {
        let buyer = topic_to_address(log.topics().get(1).copied());
        let sold_i = u128::try_from(ev.sold_id).ok()?;
        let bought_i = u128::try_from(ev.bought_id).ok()?;
        let token_in = *resolved.curve_underlying_coins.get(&(emitter, sold_i))?;
        let token_out = *resolved.curve_underlying_coins.get(&(emitter, bought_i))?;
        return build_curve_swap_evidence(
            owner,
            emitter,
            buyer,
            token_in,
            token_out,
            ev.tokens_sold,
            ev.tokens_bought,
        );
    }
    if topic0 == balancer_ext::Swap::SIGNATURE_HASH
        && let Ok(ev) = balancer_ext::Swap::decode_log_data(data)
    {
        return build_balancer_swap_evidence(emitter, log, ev.amountIn, ev.amountOut);
    }
    if topic0 == tier2_abi::Swap::SIGNATURE_HASH
        && let Ok(ev) = tier2_abi::Swap::decode_log_data(data)
    {
        return build_balancer_swap_evidence(emitter, log, ev.amountIn, ev.amountOut);
    }
    None
}

fn push_nonzero_leg(out: &mut Vec<ProtocolLifecycleLeg>, leg: ProtocolLifecycleLeg) {
    if !leg.amount.is_zero() {
        out.push(leg);
    }
}

/// Extracts exact expected 1:1 ERC-20 transfer legs from decoded protocol lifecycle events so
/// `history` suppresses ONLY matched internal protocol legs — NEVER unrelated external transfers
/// sharing a batch/multicall/NFT transaction (`R2-M6` / `R3-M6`).
fn extract_protocol_lifecycle_legs(
    owner: Address,
    emitter: Address,
    log: &Log,
    registry: &ContractRegistry,
    chain_id: ChainId,
    erc4626_assets: &BTreeMap<Address, Address>,
    out: &mut Vec<ProtocolLifecycleLeg>,
) {
    let Some(&topic0) = log.topics().first() else {
        return;
    };
    if topic0 == erc20_abi::Transfer::SIGNATURE_HASH
        || topic0 == erc721_abi::Transfer::SIGNATURE_HASH
    {
        return;
    }

    if extract_weth_wrap_legs(owner, emitter, topic0, log, registry, chain_id, out)
        || extract_erc4626_legs(owner, emitter, topic0, log, erc4626_assets, out)
        || extract_gauge_clm_makina_legs(owner, emitter, topic0, log, out)
        || extract_aave_v2_v3_legs(topic0, log, out)
    {
        return;
    }
    extract_aave_v4_legs(owner, emitter, topic0, log, out);
}

/// Emits exact 1:1 wrap/unwrap legs ONLY from decoded `WETH9.Deposit(dst, wad)` and
/// `WETH9.Withdrawal(src, wad)` events emitted by a registered WETH contract (`R3-M6`).
fn extract_weth_wrap_legs(
    owner: Address,
    emitter: Address,
    topic0: B256,
    log: &Log,
    registry: &ContractRegistry,
    chain_id: ChainId,
    out: &mut Vec<ProtocolLifecycleLeg>,
) -> bool {
    let is_weth = registry
        .get_by_address(chain_id, emitter)
        .is_some_and(|vc| vc.protocol.eq_ignore_ascii_case("weth"));
    if !is_weth {
        return false;
    }
    let data = log.data();
    if topic0 == weth_abi::Deposit::SIGNATURE_HASH
        && let Ok(ev) = weth_abi::Deposit::decode_log_data(data)
    {
        if topic_to_address(log.topics().get(1).copied()) == Some(owner) {
            push_nonzero_leg(
                out,
                ProtocolLifecycleLeg {
                    direction: InteractionDirection::Inflow,
                    token: Some(emitter),
                    counterparty: Some(Address::ZERO),
                    alt_counterparty: Some(emitter),
                    amount: ev.wad,
                },
            );
        }
        return true;
    }
    if topic0 == weth_abi::Withdrawal::SIGNATURE_HASH
        && let Ok(ev) = weth_abi::Withdrawal::decode_log_data(data)
    {
        if topic_to_address(log.topics().get(1).copied()) == Some(owner) {
            push_nonzero_leg(
                out,
                ProtocolLifecycleLeg {
                    direction: InteractionDirection::Outflow,
                    token: Some(emitter),
                    counterparty: Some(Address::ZERO),
                    alt_counterparty: Some(emitter),
                    amount: ev.wad,
                },
            );
        }
        return true;
    }
    false
}

fn extract_erc4626_legs(
    owner: Address,
    emitter: Address,
    topic0: B256,
    log: &Log,
    erc4626_assets: &BTreeMap<Address, Address>,
    out: &mut Vec<ProtocolLifecycleLeg>,
) -> bool {
    let data = log.data();
    let resolved_asset = erc4626_assets.get(&emitter).copied();

    // 1. ERC-4626 Deposit(sender, owner, assets, shares)
    if topic0 == erc4626_abi::Deposit::SIGNATURE_HASH
        && let Ok(ev) = erc4626_abi::Deposit::decode_log_data(data)
    {
        let sender = topic_to_address(log.topics().get(1).copied());
        let ev_owner = topic_to_address(log.topics().get(2).copied());
        let router_alt = sender.filter(|&s| s != owner && s != emitter);
        // Require concrete on-chain resolved `asset()` token (ZERO wildcard `token: None`!) (`R3-M6`).
        if let Some(asset_token) = resolved_asset
            && (sender == Some(owner) || ev_owner == Some(owner) || ev_owner.is_none())
        {
            push_nonzero_leg(
                out,
                ProtocolLifecycleLeg {
                    direction: InteractionDirection::Outflow,
                    token: Some(asset_token),
                    counterparty: Some(emitter),
                    alt_counterparty: router_alt,
                    amount: ev.assets,
                },
            );
        }
        if ev_owner == Some(owner) || ev_owner.is_none() {
            push_nonzero_leg(
                out,
                ProtocolLifecycleLeg {
                    direction: InteractionDirection::Inflow,
                    token: Some(emitter),
                    counterparty: Some(Address::ZERO),
                    alt_counterparty: Some(emitter),
                    amount: ev.shares,
                },
            );
        }
        return true;
    }

    // 2. ERC-4626 Withdraw(sender, receiver, owner, assets, shares)
    if topic0 == erc4626_abi::Withdraw::SIGNATURE_HASH
        && let Ok(ev) = erc4626_abi::Withdraw::decode_log_data(data)
    {
        let sender = topic_to_address(log.topics().get(1).copied());
        let receiver = topic_to_address(log.topics().get(2).copied());
        let ev_owner = topic_to_address(log.topics().get(3).copied());
        let router_alt = sender.filter(|&s| s != owner && s != emitter);
        if ev_owner == Some(owner) || ev_owner.is_none() {
            push_nonzero_leg(
                out,
                ProtocolLifecycleLeg {
                    direction: InteractionDirection::Outflow,
                    token: Some(emitter),
                    counterparty: Some(Address::ZERO),
                    alt_counterparty: Some(emitter),
                    amount: ev.shares,
                },
            );
        }
        // Require concrete on-chain resolved `asset()` token (ZERO wildcard `token: None`!) (`R3-M6`).
        if let Some(asset_token) = resolved_asset
            && (receiver == Some(owner) || receiver.is_none())
        {
            push_nonzero_leg(
                out,
                ProtocolLifecycleLeg {
                    direction: InteractionDirection::Inflow,
                    token: Some(asset_token),
                    counterparty: Some(emitter),
                    alt_counterparty: router_alt,
                    amount: ev.assets,
                },
            );
        }
        return true;
    }

    false
}

fn extract_gauge_clm_makina_legs(
    owner: Address,
    emitter: Address,
    topic0: B256,
    log: &Log,
    out: &mut Vec<ProtocolLifecycleLeg>,
) -> bool {
    let data = log.data();

    // 3. Solidly Gauge Deposit / Withdraw / ClaimRewards
    if topic0 == solidly_v2_abi::Deposit::SIGNATURE_HASH
        && let Ok(ev) = solidly_v2_abi::Deposit::decode_log_data(data)
    {
        push_nonzero_leg(
            out,
            ProtocolLifecycleLeg {
                direction: InteractionDirection::Outflow,
                token: None,
                counterparty: Some(emitter),
                alt_counterparty: None,
                amount: ev.amount,
            },
        );
        return true;
    }
    if topic0 == solidly_v2_abi::Withdraw::SIGNATURE_HASH
        && let Ok(ev) = solidly_v2_abi::Withdraw::decode_log_data(data)
    {
        push_nonzero_leg(
            out,
            ProtocolLifecycleLeg {
                direction: InteractionDirection::Inflow,
                token: None,
                counterparty: Some(emitter),
                alt_counterparty: None,
                amount: ev.amount,
            },
        );
        return true;
    }
    if topic0 == rewards_ext::ClaimRewards::SIGNATURE_HASH
        && let Ok(ev) = rewards_ext::ClaimRewards::decode_log_data(data)
    {
        push_nonzero_leg(
            out,
            ProtocolLifecycleLeg {
                direction: InteractionDirection::Inflow,
                token: None,
                counterparty: Some(emitter),
                alt_counterparty: Some(Address::ZERO),
                amount: ev.amount,
            },
        );
        return true;
    }

    // 4. Beefy CLM Deposit / Withdraw & Makina Machine Deposit
    extract_clm_and_makina_legs(owner, emitter, topic0, log, out)
}

fn extract_clm_and_makina_legs(
    owner: Address,
    emitter: Address,
    topic0: B256,
    log: &Log,
    out: &mut Vec<ProtocolLifecycleLeg>,
) -> bool {
    let data = log.data();

    if topic0 == beefy_clm_abi::Deposit::SIGNATURE_HASH
        && let Ok(ev) = beefy_clm_abi::Deposit::decode_log_data(data)
    {
        for amt in [ev.amount0, ev.amount1] {
            push_nonzero_leg(
                out,
                ProtocolLifecycleLeg {
                    direction: InteractionDirection::Outflow,
                    token: None,
                    counterparty: Some(emitter),
                    alt_counterparty: None,
                    amount: amt,
                },
            );
        }
        push_nonzero_leg(
            out,
            ProtocolLifecycleLeg {
                direction: InteractionDirection::Inflow,
                token: Some(emitter),
                counterparty: Some(Address::ZERO),
                alt_counterparty: Some(emitter),
                amount: ev.shares,
            },
        );
        return true;
    }
    if topic0 == beefy_clm_abi::Withdraw::SIGNATURE_HASH
        && let Ok(ev) = beefy_clm_abi::Withdraw::decode_log_data(data)
    {
        push_nonzero_leg(
            out,
            ProtocolLifecycleLeg {
                direction: InteractionDirection::Outflow,
                token: Some(emitter),
                counterparty: Some(Address::ZERO),
                alt_counterparty: Some(emitter),
                amount: ev.shares,
            },
        );
        for amt in [ev.amount0, ev.amount1] {
            push_nonzero_leg(
                out,
                ProtocolLifecycleLeg {
                    direction: InteractionDirection::Inflow,
                    token: None,
                    counterparty: Some(emitter),
                    alt_counterparty: None,
                    amount: amt,
                },
            );
        }
        return true;
    }
    if topic0 == makina_abi::Deposit::SIGNATURE_HASH
        && let Ok(ev) = makina_abi::Deposit::decode_log_data(data)
    {
        let sender = topic_to_address(log.topics().get(1).copied());
        let router_alt = sender.filter(|&s| s != owner && s != emitter);
        push_nonzero_leg(
            out,
            ProtocolLifecycleLeg {
                direction: InteractionDirection::Outflow,
                token: None,
                counterparty: Some(emitter),
                alt_counterparty: router_alt,
                amount: ev.assets,
            },
        );
        push_nonzero_leg(
            out,
            ProtocolLifecycleLeg {
                direction: InteractionDirection::Inflow,
                token: None,
                counterparty: Some(Address::ZERO),
                alt_counterparty: Some(emitter),
                amount: ev.shares,
            },
        );
        return true;
    }
    false
}

fn push_aave_pair(
    out: &mut Vec<ProtocolLifecycleLeg>,
    reserve_dir: InteractionDirection,
    receipt_dir: InteractionDirection,
    reserve: Address,
    amount: U256,
) {
    push_nonzero_leg(
        out,
        ProtocolLifecycleLeg {
            direction: reserve_dir,
            token: Some(reserve),
            counterparty: None,
            alt_counterparty: None,
            amount,
        },
    );
    push_nonzero_leg(
        out,
        ProtocolLifecycleLeg {
            direction: receipt_dir,
            token: None,
            counterparty: Some(Address::ZERO),
            alt_counterparty: None,
            amount,
        },
    );
}

fn extract_aave_v2_v3_legs(topic0: B256, log: &Log, out: &mut Vec<ProtocolLifecycleLeg>) -> bool {
    let data = log.data();
    let Some(reserve) = topic_to_address(log.topics().get(1).copied()) else {
        return false;
    };

    if topic0 == aave_v3_abi::Supply::SIGNATURE_HASH
        && let Ok(ev) = aave_v3_abi::Supply::decode_log_data(data)
    {
        push_aave_pair(
            out,
            InteractionDirection::Outflow,
            InteractionDirection::Inflow,
            reserve,
            ev.amount,
        );
        return true;
    }
    if topic0 == aave_v3_abi::Deposit::SIGNATURE_HASH
        && let Ok(ev) = aave_v3_abi::Deposit::decode_log_data(data)
    {
        push_aave_pair(
            out,
            InteractionDirection::Outflow,
            InteractionDirection::Inflow,
            reserve,
            ev.amount,
        );
        return true;
    }
    if topic0 == aave_v3_abi::Withdraw::SIGNATURE_HASH
        && let Ok(ev) = aave_v3_abi::Withdraw::decode_log_data(data)
    {
        push_aave_pair(
            out,
            InteractionDirection::Inflow,
            InteractionDirection::Outflow,
            reserve,
            ev.amount,
        );
        return true;
    }
    if topic0 == aave_v3_abi::Borrow::SIGNATURE_HASH
        && let Ok(ev) = aave_v3_abi::Borrow::decode_log_data(data)
    {
        push_aave_pair(
            out,
            InteractionDirection::Inflow,
            InteractionDirection::Inflow,
            reserve,
            ev.amount,
        );
        return true;
    }
    if topic0 == aave_v3_abi::Repay::SIGNATURE_HASH
        && let Ok(ev) = aave_v3_abi::Repay::decode_log_data(data)
    {
        push_aave_pair(
            out,
            InteractionDirection::Outflow,
            InteractionDirection::Outflow,
            reserve,
            ev.amount,
        );
        return true;
    }
    false
}

fn extract_aave_v4_legs(
    owner: Address,
    emitter: Address,
    topic0: B256,
    log: &Log,
    out: &mut Vec<ProtocolLifecycleLeg>,
) {
    let data = log.data();
    let caller = topic_to_address(log.topics().get(2).copied());
    let alt = caller.filter(|&c| c != owner && c != emitter);

    if topic0 == aave_v4_abi::Supply::SIGNATURE_HASH
        && let Ok(ev) = aave_v4_abi::Supply::decode_log_data(data)
    {
        push_nonzero_leg(
            out,
            ProtocolLifecycleLeg {
                direction: InteractionDirection::Outflow,
                token: None,
                counterparty: Some(emitter),
                alt_counterparty: alt,
                amount: ev.suppliedAmount,
            },
        );
        push_nonzero_leg(
            out,
            ProtocolLifecycleLeg {
                direction: InteractionDirection::Inflow,
                token: None,
                counterparty: Some(Address::ZERO),
                alt_counterparty: None,
                amount: ev.suppliedShares,
            },
        );
    } else if topic0 == aave_v4_abi::Withdraw::SIGNATURE_HASH
        && let Ok(ev) = aave_v4_abi::Withdraw::decode_log_data(data)
    {
        push_nonzero_leg(
            out,
            ProtocolLifecycleLeg {
                direction: InteractionDirection::Outflow,
                token: None,
                counterparty: Some(Address::ZERO),
                alt_counterparty: None,
                amount: ev.withdrawnShares,
            },
        );
        push_nonzero_leg(
            out,
            ProtocolLifecycleLeg {
                direction: InteractionDirection::Inflow,
                token: None,
                counterparty: Some(emitter),
                alt_counterparty: alt,
                amount: ev.withdrawnAmount,
            },
        );
    } else if topic0 == aave_v4_abi::Borrow::SIGNATURE_HASH
        && let Ok(ev) = aave_v4_abi::Borrow::decode_log_data(data)
    {
        push_nonzero_leg(
            out,
            ProtocolLifecycleLeg {
                direction: InteractionDirection::Inflow,
                token: None,
                counterparty: Some(emitter),
                alt_counterparty: alt,
                amount: ev.drawnAmount,
            },
        );
        push_nonzero_leg(
            out,
            ProtocolLifecycleLeg {
                direction: InteractionDirection::Inflow,
                token: None,
                counterparty: Some(Address::ZERO),
                alt_counterparty: None,
                amount: ev.drawnShares,
            },
        );
    }
}

/// Construct and pin up to `concurrency.max(1)` jobs now, then pull one replacement
/// per success. Return values in input order and stop at the first error polled.
///
/// Do required preparation before calling this function. Iterator callbacks for
/// the remaining tail may never run. Dropping the dispatch releases pending jobs,
/// buffered successes and the iterator without polling or admitting more work.
pub(crate) fn run_bounded_indexed<F, T>(
    concurrency: usize,
    futures: impl IntoIterator<Item = F, IntoIter: Send>,
) -> impl Future<Output = Result<Vec<T>, IndexerError>> + Send
where
    T: Send,
    F: Future<Output = Result<T, IndexerError>> + Send,
{
    use std::task::Poll;

    let mut queued = futures
        .into_iter()
        .enumerate()
        .map(|(idx, fut)| (idx, Box::pin(fut)))
        .fuse();
    // Reserve at most the usual history window. Larger limits grow on actual items,
    // independently of the iterator's size hint.
    let limit = concurrency.max(1);
    let mut active = Vec::with_capacity(limit.min(16));
    for item in queued.by_ref().take(limit) {
        active.push(item);
    }
    let mut completed = Vec::with_capacity(active.len());

    std::future::poll_fn(move |cx| {
        loop {
            let mut ready_item = None;
            for (pos, (_, fut)) in active.iter_mut().enumerate() {
                if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                    ready_item = Some((pos, res));
                    break;
                }
            }
            let Some((pos, res)) = ready_item else {
                if active.is_empty() {
                    let mut done = std::mem::take(&mut completed);
                    done.sort_unstable_by_key(|(idx, _)| *idx);
                    return Poll::Ready(Ok(done.into_iter().map(|(_, val)| val).collect()));
                }
                return Poll::Pending;
            };
            // The last active job takes this slot before the replacement joins the
            // end. This order determines which error wins when several are ready.
            let (idx, _) = active.swap_remove(pos);
            completed.push((idx, res?));
            if let Some(next_item) = queued.next() {
                active.push(next_item);
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use hpm_protocols::discovery::all_position_log_filters;
    use std::sync::Arc;

    #[test]
    fn bounded_indexed_stalls_at_the_limit_and_cancels_on_drop() {
        fn assert_send(_: &impl Send) {}

        for (limit, window) in [(0, 1), (16, 16)] {
            let live = Arc::new(());
            // This exact size hint would overflow any eager queue or result allocation.
            let jobs = (0..usize::MAX).map(|_| {
                assert!(Arc::strong_count(&live) <= window, "pulled past the window");
                let guard = Arc::clone(&live);
                async move {
                    std::future::pending::<()>().await;
                    Ok(guard)
                }
            });
            let mut task = Box::pin(run_bounded_indexed(limit, jobs));
            assert_send(&task);
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            for _ in 0..2 {
                assert!(task.as_mut().poll(&mut cx).is_pending(), "all jobs stalled");
                assert_eq!(Arc::strong_count(&live), window + 1);
            }
            drop(task);
            assert_eq!(Arc::strong_count(&live), 1);
        }
    }

    #[test]
    fn bounded_indexed_refills_around_a_slow_job_and_restores_order() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let release = &tokio::sync::Notify::new();
        let finished = &AtomicUsize::new(0);
        let jobs = (0..6).map(|idx| async move {
            if idx == 0 {
                release.notified().await;
            }
            finished.fetch_add(1, Ordering::Relaxed);
            Ok(idx)
        });
        let mut task = std::pin::pin!(run_bounded_indexed(2, jobs));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(
            task.as_mut().poll(&mut cx).is_pending(),
            "first job blocked"
        );
        assert_eq!(finished.load(Ordering::Relaxed), 5);
        release.notify_one();
        let result = task.as_mut().poll(&mut cx);
        assert!(
            matches!(result, std::task::Poll::Ready(Ok(values)) if values == [0, 1, 2, 3, 4, 5]),
            "results must follow input order"
        );
    }

    #[test]
    fn bounded_indexed_nested_fallback_preserves_poll_order_and_drops_partial_results() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::task::{Context, Poll, Waker};

        #[derive(Clone, Copy)]
        enum Finish {
            Cancel,
            Fail,
            Complete,
        }

        for finish in [Finish::Cancel, Finish::Fail, Finish::Complete] {
            // Model factory groups falling back to individual scans. Only group 1
            // and member 21 of group 2 can finish before the second poll.
            let groups = [vec![0, 1, 2], vec![10], vec![20, 21, 22, 23], vec![30]];
            let released = &AtomicBool::new(false);
            let polls = &parking_lot::Mutex::new(Vec::new());
            let live = &Arc::new(());
            let scan = |id| {
                let guard = Arc::clone(live);
                async move {
                    std::future::poll_fn(|cx| {
                        polls.lock().push(id);
                        if released.load(Ordering::Relaxed) || matches!(id, 10 | 21) {
                            Poll::Ready(())
                        } else {
                            cx.waker().wake_by_ref();
                            Poll::Pending
                        }
                    })
                    .await;
                    if matches!(finish, Finish::Fail) && id == 20 {
                        return Err(IndexerError::Overflow("member 20"));
                    }
                    Ok((id, guard))
                }
            };
            let mut admitted = 0;
            let jobs = groups.into_iter().map(|members| {
                admitted += 1;
                async move { run_bounded_indexed(2, members.into_iter().map(scan)).await }
            });
            let mut task = Box::pin(run_bounded_indexed(2, jobs));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(task.as_mut().poll(&mut cx).is_pending(), "siblings blocked");
            // Traces from the eager scheduler. Four scans are pending, and two
            // results are held at different levels. No input past either window.
            assert_eq!(
                std::mem::take(&mut *polls.lock()),
                [0, 1, 10, 0, 1, 20, 21, 20, 22]
            );
            assert_eq!(Arc::strong_count(live), 1 + 4 + 2);
            released.store(true, Ordering::Relaxed);
            match finish {
                Finish::Cancel => {}
                Finish::Fail => {
                    assert!(
                        matches!(
                            task.as_mut().poll(&mut cx),
                            Poll::Ready(Err(IndexerError::Overflow("member 20")))
                        ),
                        "inner error must stop both levels"
                    );
                    assert_eq!(*polls.lock(), [0, 1, 2, 20]);
                }
                Finish::Complete => {
                    let result = task.as_mut().poll(&mut cx).map_ok(|rows| {
                        rows.into_iter()
                            .flatten()
                            .map(|(id, _)| id)
                            .collect::<Vec<_>>()
                    });
                    assert_eq!(*polls.lock(), [0, 1, 2, 20, 22, 23, 30]);
                    assert!(
                        matches!(result, Poll::Ready(Ok(ids)) if ids == [0, 1, 2, 10, 20, 21, 22, 23, 30]),
                        "both levels must restore input order"
                    );
                }
            }
            drop(task);
            if matches!(finish, Finish::Cancel) {
                assert_eq!(admitted, 3);
                assert!(polls.lock().is_empty(), "cancellation polled a job");
            }
            assert_eq!(Arc::strong_count(live), 1);
        }
    }

    #[tokio::test]
    async fn bounded_indexed_stops_at_the_first_polled_error_without_refilling() {
        // Removing the first success swaps job 2 ahead of job 1 in the active window.
        for (first_fails, expected, pulled) in [(true, "first", 3), (false, "third", 4)] {
            let live = Arc::new(());
            let mut constructed = 0;
            let jobs = (0..10).map(|idx| {
                constructed += 1;
                let guard = Arc::clone(&live);
                async move {
                    match idx {
                        0 if first_fails => Err(IndexerError::Overflow("first")),
                        0 => Ok(guard),
                        1 => Err(IndexerError::Overflow("second")),
                        2 => Err(IndexerError::Overflow("third")),
                        _ => std::future::pending().await,
                    }
                }
            });
            let result = run_bounded_indexed(3, jobs).await;
            assert!(
                matches!(result, Err(IndexerError::Overflow(msg)) if msg == expected),
                "poll order changed"
            );
            assert_eq!(constructed, pulled);
            assert_eq!(Arc::strong_count(&live), 1);
        }
    }

    #[tokio::test]
    async fn bounded_indexed_stops_at_first_none_even_with_an_unbounded_limit() {
        let mut items = [Some(1), None, Some(2)].into_iter();
        let jobs = std::iter::from_fn(|| items.next().flatten()).map(|i| std::future::ready(Ok(i)));
        assert_eq!(run_bounded_indexed(usize::MAX, jobs).await.unwrap(), [1]);
        assert_eq!(items.next(), Some(Some(2)));

        let empty = std::iter::empty::<std::future::Ready<Result<(), IndexerError>>>();
        assert!(
            run_bounded_indexed(usize::MAX, empty)
                .await
                .unwrap()
                .is_empty(),
            "empty input"
        );
    }

    #[test]
    fn aave_v4_spoke_account_data_unscales_ray_debt_ceil() {
        let ray = U256::from(10_u128).pow(U256::from(27_u64));
        let probe = hpm_protocols::discovery::probe_aave_v4_spoke_account(
            Address::repeat_byte(0x44),
            Address::repeat_byte(0x11),
        );
        let encoded = aave_v4_abi::getUserAccountDataCall::abi_encode_returns(
            &aave_v4_abi::getUserAccountDataReturn {
                riskPremium: U256::from(100_u64),
                avgCollateralFactor: U256::from(8_000_u64),
                healthFactor: U256::from(2_u64) * U256::from(10_u128).pow(U256::from(18_u64)),
                totalCollateralValue: U256::from(5_000_000_000_u64),
                // 2_000_000_000 * 1e27 + 1 wei in Ray -> ceiling unscale = 2_000_000_001
                totalDebtValue: U256::from(2_000_000_000_u64) * ray + U256::from(1_u64),
                activeCollateralCount: U256::from(1_u64),
                borrowedCount: U256::from(1_u64),
            },
        );
        let res = MulticallResult {
            succeeded: true,
            return_data: Bytes::from(encoded),
        };
        let mut acc = PositionAccumulator::new(&probe, None);
        assert!(decode_probe_result(&probe, &res, None, &mut acc));
        assert_eq!(
            acc.balance_or_shares,
            Some(Known::Known(U256::from(5_000_000_000_u64)))
        );
        assert_eq!(
            acc.debt_amount,
            Some(Known::Known(U256::from(2_000_000_001_u64)))
        );
        assert_eq!(
            acc.lending_detail,
            Some(Known::Known(LendingAccountObservation {
                total_collateral_base: U256::from(5_000_000_000_u64),
                total_debt_base: U256::from(2_000_000_001_u64),
                available_borrows_base: U256::ZERO,
                health_factor_wad: U256::from(2_u64) * U256::from(10_u128).pow(U256::from(18_u64)),
            }))
        );
    }

    #[test]
    fn wallet_log_scan_batches_collapse_five_scans_to_three_and_deduplicate_overlaps() {
        let owner = Address::repeat_byte(0xAA);
        let owner_topic = B256::left_padding_from(owner.as_slice());
        let mut filters = all_position_log_filters();
        append_extra_wallet_log_filters(&mut filters);

        let (batches, lookup) =
            build_wallet_log_scan_batches(Chain::Base, 1_000, 101_000, 1_000, owner, &filters);

        // Collapses legacy 5 full-chain scans (outbound, inbound, topic1, topic2, topic3) -> 3.
        assert_eq!(batches.len(), 3);
        let [t1_batch, t2_batch, t3_batch] = batches.as_slice() else {
            return;
        };

        assert_eq!(
            t1_batch.request.topics[1].as_deref(),
            Some(&[owner_topic][..])
        );
        assert!(t1_batch.request.topics[2].is_none());
        assert!(t1_batch.request.topics[3].is_none());

        assert!(t2_batch.request.topics[1].is_none());
        assert_eq!(
            t2_batch.request.topics[2].as_deref(),
            Some(&[owner_topic][..])
        );
        assert!(t2_batch.request.topics[3].is_none());

        assert!(t3_batch.request.topics[1].is_none());
        assert!(t3_batch.request.topics[2].is_none());
        assert_eq!(
            t3_batch.request.topics[3].as_deref(),
            Some(&[owner_topic][..])
        );

        let t1_topics = t1_batch.request.topics[0].as_ref().unwrap();
        let t2_topics = t2_batch.request.topics[0].as_ref().unwrap();
        let t3_topics = t3_batch.request.topics[0].as_ref().unwrap();

        // Every OR-list must be strictly deduplicated and within the RPC cap.
        for list in [t1_topics, t2_topics, t3_topics] {
            let unique: BTreeSet<B256> = list.iter().copied().collect();
            assert_eq!(unique.len(), list.len());
            assert!(list.len() <= MAX_WALLET_LOG_TOPIC0_OR_LEN);
        }

        // Overlapping Topic1OrTopic2 + Topic2 signatures (Transfer, SolidlyV2.Swap, UniV3.Swap)
        // must appear in both topic1 and topic2 merged lists exactly once each.
        for sig in [
            erc20_abi::Transfer::SIGNATURE_HASH,
            uni_v2_abi::Swap::SIGNATURE_HASH,
            solidly_v2_abi::Swap::SIGNATURE_HASH,
            uni_v3_abi::Swap::SIGNATURE_HASH,
        ] {
            assert_eq!(t1_topics.iter().filter(|&&t| t == sig).count(), 1);
            assert_eq!(t2_topics.iter().filter(|&&t| t == sig).count(), 1);
            assert!(!t3_topics.contains(&sig));
        }

        // Topic1-only, Topic2-only, Topic3-only, and GlobalFactory placement preserved.
        assert!(t1_topics.contains(&weth_abi::Deposit::SIGNATURE_HASH));
        assert!(!t2_topics.contains(&weth_abi::Deposit::SIGNATURE_HASH));
        assert!(t2_topics.contains(&aave_v3_abi::Supply::SIGNATURE_HASH));
        assert!(!t1_topics.contains(&aave_v3_abi::Supply::SIGNATURE_HASH));
        assert!(t3_topics.contains(&erc4626_abi::Withdraw::SIGNATURE_HASH));
        assert!(!t1_topics.contains(&uni_v2_abi::Sync::SIGNATURE_HASH));
        assert!(!t2_topics.contains(&uni_v2_abi::Sync::SIGNATURE_HASH));
        assert!(!t3_topics.contains(&uni_v2_abi::Sync::SIGNATURE_HASH));

        // First-seen lookup semantics remain deterministic (`ERC20.Transfer` wins over `ERC721`).
        assert_eq!(
            lookup.get(&erc20_abi::Transfer::SIGNATURE_HASH),
            Some(&(ProtocolId::Weth, "ERC20.Transfer"))
        );

        // Oversized topic0 OR-list (> MAX_WALLET_LOG_TOPIC0_OR_LEN) chunks deterministically.
        let synthetic_filters: Vec<LogTopicFilterSpec> = (1_u64..=130_u64)
            .map(|idx| LogTopicFilterSpec {
                protocol: ProtocolId::Weth,
                event_name: "Synthetic",
                topic0: B256::from(U256::from(idx).to_be_bytes::<32>()),
                owner_slot: OwnerTopicSlot::Topic1,
            })
            .collect();
        let (chunked, _) =
            build_wallet_log_scan_batches(Chain::Base, 1, 100, 50, owner, &synthetic_filters);
        assert_eq!(chunked.len(), 3);
        let lengths: Vec<usize> = chunked
            .iter()
            .map(|r| r.request.topics[0].as_ref().unwrap().len())
            .collect();
        assert_eq!(lengths, vec![64, 64, 2]);
    }

    #[test]
    fn counterparty_batches_omit_wide_gaps_between_multi_block_groups() {
        let a = Address::repeat_byte(1);
        let b = Address::repeat_byte(2);
        let ranges = |pairs: &[(u64, Address)]| {
            let lookups = pairs.iter().map(|&pair| (pair, BTreeSet::new())).collect();
            let batches = build_counterparty_swap_scan_batches(Chain::Base, 1_000, &lookups);
            let members: Vec<_> = batches
                .iter()
                .flat_map(|batch| &batch.members)
                .copied()
                .collect();
            assert_eq!(members, pairs);
            batches
                .into_iter()
                .map(|batch| {
                    let request = batch.request;
                    (request.from_block, request.to_block, request.addresses)
                })
                .collect::<Vec<_>>()
        };

        assert_eq!(
            ranges(&[(10, a), (13, b), (956, b), (959, b)]),
            [(10, 13, vec![a, b]), (956, 959, vec![b])]
        );
        let two_spans = |end, emitter| {
            ranges(&[
                (0, a),
                (3, a),
                (996, a),
                (end, a),
                (1_000, emitter),
                (1_003, emitter),
                (1_996, emitter),
                (1_999, emitter),
            ])
        };
        assert_eq!(
            two_spans(999, a),
            [
                (0, 3, vec![a]),
                (996, 1_003, vec![a]),
                (1_996, 1_999, vec![a])
            ]
        );
        // Leave an unqueried block out of the scan and respect the one extra batch budget.
        assert_eq!(
            two_spans(998, a),
            [
                (0, 3, vec![a]),
                (996, 998, vec![a]),
                (1_000, 1_999, vec![a])
            ]
        );
        assert_eq!(
            two_spans(999, b),
            [
                (0, 3, vec![a]),
                (996, 999, vec![a]),
                (1_000, 1_999, vec![b])
            ]
        );
        // Multiple counterparties at a single height still make a single-block read.
        assert_eq!(
            ranges(&[(10, a), (10, b), (956, b), (959, b)]),
            [(10, 959, vec![a, b])]
        );
        assert_eq!(
            ranges(&[(10, a), (13, b), (959, b)]),
            [(10, 959, vec![a, b])]
        );
        assert_eq!(
            ranges(&[(10, a), (13, b), (513, b), (959, b)]),
            [(10, 959, vec![a, b])]
        );
    }

    #[test]
    fn swap_counterparties_match_the_pair_scan() {
        let addr = Address::repeat_byte;
        let a = addr(10);
        let b = addr(11);
        for n in [0, 1, 32, 56, 57, 64, 128, 256] {
            // Stop at an early hit, resume for a second token, then force a full
            // miss. Subsequent matches must see the whole previously scanned prefix.
            let mut endpoints = TxTransferEndpoints {
                inflows: vec![(addr(5), b), (addr(2), a), (addr(3), b)],
                outflows: vec![(addr(2), b), (addr(2), a), (addr(4), a)],
            };
            endpoints
                .inflows
                .extend(std::iter::repeat_n((addr(1), a), n));
            endpoints
                .inflows
                .extend([(addr(2), b), (addr(5), a), (addr(5), b)]);
            endpoints
                .outflows
                .extend(std::iter::repeat_n((addr(1), a), n));
            endpoints
                .outflows
                .extend([(addr(5), b), (addr(3), b), (addr(3), a), (addr(2), a)]);
            for i in (20..=u8::MAX).take(n) {
                endpoints.inflows.push((addr(i), a));
                endpoints
                    .outflows
                    .push((addr(i), if i % 2 == 0 { a } else { b }));
            }

            let mut expected = BTreeSet::new();
            for &(cp, token) in &endpoints.outflows {
                if endpoints
                    .inflows
                    .iter()
                    .any(|&(other, asset)| other == cp && asset != token)
                {
                    expected.insert(cp);
                }
            }
            let mut actual = BTreeSet::new();
            endpoints.for_each_swap_counterparty(|cp| {
                actual.insert(cp);
            });
            assert_eq!(actual, expected, "transfer count {n}");
        }
    }

    #[test]
    fn sparse_counterparty_lookups_preserve_hashless_pairs_in_unordered_logs() {
        use InteractionDirection::{Inflow, Outflow};

        let cp = Address::repeat_byte(1);
        let a = Address::repeat_byte(2);
        let b = Address::repeat_byte(3);
        let mut footprint = WalletLogFootprint::default();
        let singletons = (1..=18).map(|block| (block, 7, 0, Outflow, a));
        for (block_number, tx_index, log_index, direction, asset) in singletons.chain([
            (19, 7, 0, Outflow, a),
            (19, 7, 1, Inflow, b),
            (20, 7, 0, Outflow, a),
            (20, 8, 1, Inflow, b), // Different transactions.
            (21, 7, 0, Outflow, a),
            (21, 7, 1, Inflow, a), // Same asset.
            (22, 7, 0, Inflow, a),
            (22, 7, 1, Inflow, b), // Same direction.
        ]) {
            footprint.interactions.push(DiscoveredInteraction {
                block_number,
                tx_hash: B256::ZERO,
                tx_index,
                log_index,
                emitter: asset,
                protocol: ProtocolId::Weth,
                event_name: "ERC20.Transfer",
                direction,
                asset,
                amount: U256::from(1),
                token_id: None,
            });
            footprint.erc20_transfer_meta.insert(
                (block_number, tx_index, log_index),
                TransferCounterpartyMeta {
                    from: (direction == Inflow).then_some(cp),
                    to: (direction == Outflow).then_some(cp),
                },
            );
        }
        let expected = BTreeMap::from([((19, cp), BTreeSet::from([(19, B256::ZERO, 7)]))]);
        assert_eq!(collect_counterparty_swap_lookups(&footprint), expected);

        // Separate the two legs of block 19 while keeping the sparse prefix ordered.
        footprint.interactions.sort_by_key(|row| row.log_index);
        assert_eq!(collect_counterparty_swap_lookups(&footprint), expected);
    }

    #[test]
    fn counterparty_lookups_require_metadata_and_skip_existing_swaps() {
        let cp = Address::repeat_byte(1);
        let hash = B256::repeat_byte(2);
        let mut footprint = WalletLogFootprint::default();
        for tx_index in 0..5 {
            for (offset, direction, asset) in [
                (0, InteractionDirection::Outflow, Address::repeat_byte(3)),
                (1, InteractionDirection::Inflow, Address::repeat_byte(4)),
            ] {
                let log_index = tx_index * 2 + offset;
                footprint.interactions.push(DiscoveredInteraction {
                    block_number: 42,
                    tx_hash: if tx_index == 4 { hash } else { B256::ZERO },
                    tx_index,
                    log_index,
                    emitter: asset,
                    protocol: ProtocolId::Weth,
                    event_name: "ERC20.Transfer",
                    direction,
                    asset,
                    amount: U256::from(1),
                    token_id: None,
                });
                if (tx_index, offset) != (1, 0) && (tx_index, offset) != (2, 1) {
                    footprint.erc20_transfer_meta.insert(
                        (42, tx_index, log_index),
                        TransferCounterpartyMeta {
                            from: (offset == 1).then_some(cp),
                            to: (offset == 0).then_some(cp),
                        },
                    );
                }
            }
        }
        footprint.dex_swaps.insert((42, B256::ZERO, 3), Vec::new());
        assert_eq!(
            collect_counterparty_swap_lookups(&footprint),
            BTreeMap::from([(
                (42, cp),
                BTreeSet::from([(42, B256::ZERO, 0), (42, hash, 0)])
            )])
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers empty, dense 1k, wide sparse gap, 130-address chunking, and max_span clamping in one table"
    )]
    fn counterparty_swap_scan_batches_coalesce_spans_chunk_addresses_and_preserve_disjoint_coverage()
     {
        let make_addr = |idx: u64| -> Address {
            let mut bytes = [0_u8; 20];
            bytes[0] = 0xCC;
            if let Some(dst) = bytes.get_mut(12..20) {
                dst.copy_from_slice(&idx.to_be_bytes());
            }
            Address::from(bytes)
        };
        let make_tx = |blk: u64, idx: u64| -> TxLogKey {
            (blk, B256::from(U256::from(idx + 1).to_be_bytes::<32>()), 0)
        };

        // 1. Empty lookups -> zero batches.
        let empty: BTreeMap<(u64, Address), BTreeSet<TxLogKey>> = BTreeMap::new();
        assert_eq!(
            build_counterparty_swap_scan_batches(Chain::Base, 1_000, &empty),
            Vec::new()
        );

        // 2. 100 lookups across 1_000 blocks & 10 counterparties -> 1 single coalesced batch.
        let mut dense_1k: BTreeMap<(u64, Address), BTreeSet<TxLogKey>> = BTreeMap::new();
        for i in 0_u64..100 {
            let blk = 10_000 + i * 10;
            let cp = make_addr(i % 10 + 1);
            dense_1k
                .entry((blk, cp))
                .or_default()
                .insert(make_tx(blk, i));
        }
        let batches_1k = build_counterparty_swap_scan_batches(Chain::Base, 1_000, &dense_1k);
        assert_eq!(batches_1k.len(), 1);
        let only = batches_1k.first().unwrap();
        assert_eq!(only.request.from_block, 10_000);
        assert_eq!(only.request.to_block, 10_990);
        assert_eq!(only.request.initial_chunk_size, 991);
        assert_eq!(only.request.addresses.len(), 10);
        assert_eq!(only.members.len(), 100);

        // 3. Wide sparse gap (blocks 100..=105 and 500_100..=500_105) -> 2 tight batches, zero gap scan.
        let mut sparse: BTreeMap<(u64, Address), BTreeSet<TxLogKey>> = BTreeMap::new();
        for (i, blk) in [100_u64, 105, 500_100, 500_105].into_iter().enumerate() {
            let cp = make_addr(1);
            sparse
                .entry((blk, cp))
                .or_default()
                .insert(make_tx(blk, u64::try_from(i).unwrap()));
        }
        let sparse_batches = build_counterparty_swap_scan_batches(Chain::Base, 1_000, &sparse);
        assert_eq!(sparse_batches.len(), 2);
        assert_eq!(
            (
                sparse_batches.first().unwrap().request.from_block,
                sparse_batches.first().unwrap().request.to_block
            ),
            (100, 105)
        );
        assert_eq!(
            (
                sparse_batches.get(1).unwrap().request.from_block,
                sparse_batches.get(1).unwrap().request.to_block
            ),
            (500_100, 500_105)
        );

        // 4. 130 distinct counterparties across blocks 100..=229 -> 3 disjoint address chunks
        //    covering every `(blk, cp)` pair EXACTLY once!
        let mut many_cps: BTreeMap<(u64, Address), BTreeSet<TxLogKey>> = BTreeMap::new();
        for i in 0_u64..130 {
            let blk = 100 + i;
            let cp = make_addr(i + 1);
            many_cps
                .entry((blk, cp))
                .or_default()
                .insert(make_tx(blk, i));
        }
        // Also repeat `cp 1` at block 200 to verify no duplicate coverage across chunks.
        many_cps
            .entry((200, make_addr(1)))
            .or_default()
            .insert(make_tx(200, 999));
        let cp_batches = build_counterparty_swap_scan_batches(Chain::Base, 1_000, &many_cps);
        assert_eq!(cp_batches.len(), 3);
        let addr_lens: Vec<usize> = cp_batches
            .iter()
            .map(|b| b.request.addresses.len())
            .collect();
        assert_eq!(addr_lens, vec![64, 64, 2]);
        for &(blk, cp) in many_cps.keys() {
            let cover_count = cp_batches
                .iter()
                .filter(|b| {
                    blk >= b.request.from_block
                        && blk <= b.request.to_block
                        && b.request.addresses.contains(&cp)
                })
                .count();
            assert_eq!(cover_count, 1);
            let member_count = cp_batches
                .iter()
                .filter(|b| b.members.contains(&(blk, cp)))
                .count();
            assert_eq!(member_count, 1);
        }

        // 5. Large caller `max_span_blocks` (10_000) clamps to `MAX_COUNTERPARTY_SWAP_SPAN_BLOCKS` (1_000).
        let mut wide_10k: BTreeMap<(u64, Address), BTreeSet<TxLogKey>> = BTreeMap::new();
        for i in 0_u64..100 {
            let blk = 1_000 + i * 100;
            wide_10k
                .entry((blk, make_addr(1)))
                .or_default()
                .insert(make_tx(blk, i));
        }
        let clamped_batches = build_counterparty_swap_scan_batches(Chain::Base, 10_000, &wide_10k);
        assert_eq!(clamped_batches.len(), 10);
        for b in &clamped_batches {
            assert!(
                b.request
                    .to_block
                    .saturating_sub(b.request.from_block)
                    .saturating_add(1)
                    <= MAX_COUNTERPARTY_SWAP_SPAN_BLOCKS
            );
        }
    }
}
