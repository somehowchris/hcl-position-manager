//! 7-Step Local REVM Simulation Pipeline executing exact concrete [`LoweredBundle`] artifacts
//! without re-lowering (`SPEC-03 §3.1`, `FC-01`/`FC-02`/`FC-08`/`FC-10`).
#![deny(clippy::arithmetic_side_effects)]

use std::ops::Range;

mod certificate;
mod execute;
mod fc10_guard;
mod observe;
mod prestate;
mod report;
mod request;

pub use certificate::{
    CertifiedWaveSpendAttestation, SimulationOutcomeEvidence, compute_simulation_report_digest,
    verify_certificate_against_bundle, verify_report_matches_certificate,
};
pub(crate) use fc10_guard::ASSERT_POST_CONDITIONS_SELECTOR;
pub use fc10_guard::CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH;
pub use prestate::runtime_codehash;
pub use report::SimulationOutput;
pub use request::{
    AssetBasePrice, ContractVerificationSpec, MAINNET_USDT_ADDRESS, PostConditionEnforcement,
    ProtocolHealthProbe, RegistryEnforcement, SimulationRequest, TrackedAllowanceQuery,
    TrackedBalanceQuery, default_void_return_erc20_allowlist,
};

use alloy_sol_types::sol;
use hpm_execution_ir::LoweredBundle;
use hpm_rpc::{PinnedGasQuote, RollupDaModel};
#[cfg(doc)]
use revm::database::CacheDB;

use crate::chain_rules::ChainSimulator;
use crate::db::SimBackendDb;
use crate::decode::extract_erc20_transfers;
use crate::error::SimError;
use crate::guards::WitnessPinningStatus;

use execute::{execute_calls_on_overlay, materialize_exact_lowered_calls};
use observe::{
    ObservedStates, collect_managed_custody_accounts, collect_tracked_accounts,
    discover_custody_erc20_balances, observe_state_snapshot,
};
use prestate::{validate_bundle_context, verify_pre_state_contracts};
use report::{AssembleContext, assemble_simulation_output};

sol! {
    function balanceOf(address account) external view returns (uint256);
    function allowance(address owner, address spender) external view returns (uint256);

    function getUserAccountData(address user)
        external
        view
        returns (
            uint256 totalCollateralBase,
            uint256 totalDebtBase,
            uint256 availableBorrowsBase,
            uint256 currentLiquidationThreshold,
            uint256 ltv,
            uint256 healthFactor
        );

    function getAccountLiquidity(address account)
        external
        view
        returns (uint256 error, uint256 liquidity, uint256 shortfall);

    struct Call3 {
        address target;
        bool allowFailure;
        bytes callData;
    }

    struct Call3Value {
        address target;
        bool allowFailure;
        uint256 value;
        bytes callData;
    }

    struct Multicall3Result {
        bool success;
        bytes returnData;
    }

    function aggregate3(Call3[] calldata calls)
        external
        payable
        returns (Multicall3Result[] memory returnData);

    function aggregate3Value(Call3Value[] calldata calls)
        external
        payable
        returns (Multicall3Result[] memory returnData);

    function execute(bytes32[] calldata commands, bytes[] memory state)
        external
        payable
        returns (bytes[] memory);

    function executeAndReturnData11818653(
        bytes32[] calldata commands,
        bytes[] memory state,
        uint128 bitmap,
        bytes32[] calldata proof
    ) external payable returns (bool, bytes memory);
}

/// 100% local REVM simulation engine executing concrete [`LoweredBundle`] bytes over a static-
/// dispatch [`SimBackendDb`].
#[derive(Clone, Debug)]
pub struct Simulator {
    backend: SimBackendDb,
    gas_quote: Option<PinnedGasQuote>,
}

impl Simulator {
    /// Creates a new [`Simulator`] backed by `backend` (`OfflineWitness` or `ErpcFork`).
    #[must_use]
    pub const fn new(backend: SimBackendDb) -> Self {
        Self {
            backend,
            gas_quote: None,
        }
    }

    /// Supplies a gas quote for an offline Nitro simulation or reuses a live batch's quote.
    /// The quote must bind the same chain, height and hash as every candidate's state.
    #[must_use]
    pub const fn with_pinned_gas_quote(mut self, gas_quote: PinnedGasQuote) -> Self {
        self.gas_quote = Some(gas_quote);
        self
    }

    /// Borrows the underlying [`SimBackendDb`].
    #[must_use]
    pub const fn backend(&self) -> &SimBackendDb {
        &self.backend
    }

    /// Runs the full 7-step local REVM simulation pipeline against `bundle` and `req`.
    ///
    /// Executes the exact lowered bytes inside an isolated per-candidate [`CacheDB`] write overlay
    /// without mutating the base witness/fork snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`SimError`] on `ExecutionId` mismatch (`FC-01`), block/reorg mismatch, unsupported
    /// chain or hardfork (`FC-08`), pre-state contract/proxy verification failure (`FC-02`,
    /// `E3031`..`E3034`), missing witness / RPC unavailability, or resource budget exhaustion.
    pub fn simulate_bundle(
        &self,
        bundle: &LoweredBundle,
        req: &SimulationRequest<'_>,
    ) -> Result<SimulationOutput, SimError> {
        let output = self.simulate_on_overlay(bundle, req, None)?;
        if output.report.certificate.is_some() {
            self.backend.verify_canonical_before_certification()?;
        }
        Ok(output)
    }

    /// Runs each candidate in its own write overlay over the simulator's shared read cache.
    ///
    /// Results retain input order, including individual simulation errors. Live canonicality is
    /// checked once at the end, before any result can be used.
    ///
    /// # Errors
    ///
    /// Returns a batch-level error if the shared pinned block fails canonicality verification.
    pub fn simulate_candidates(
        &self,
        candidates: &[(&LoweredBundle, &SimulationRequest<'_>)],
    ) -> Result<Vec<Result<SimulationOutput, SimError>>, SimError> {
        self.simulate_candidates_with_tx_balance_ranges(
            candidates.iter().map(|&(bundle, req)| (bundle, req, None)),
        )
    }

    /// Simulates candidates and optionally measures tracked ERC-20 balances across a
    /// contiguous range of sealed transactions, excluding any surrounding statements.
    ///
    /// # Errors
    ///
    /// Returns a batch-level error if the shared pinned block fails canonicality verification.
    pub fn simulate_candidates_with_tx_balance_ranges<'a>(
        &self,
        candidates: impl IntoIterator<
            Item = (
                &'a LoweredBundle,
                &'a SimulationRequest<'a>,
                Option<&'a Range<usize>>,
            ),
        >,
    ) -> Result<Vec<Result<SimulationOutput, SimError>>, SimError> {
        let outputs: Vec<_> = candidates
            .into_iter()
            .map(|(bundle, req, range)| self.simulate_on_overlay(bundle, req, range))
            .collect();
        if !outputs.is_empty() {
            self.backend.verify_canonical_before_certification()?;
        }
        Ok(outputs)
    }

    fn simulate_on_overlay(
        &self,
        bundle: &LoweredBundle,
        req: &SimulationRequest<'_>,
        balance_range: Option<&Range<usize>>,
    ) -> Result<SimulationOutput, SimError> {
        // Step 1: Context pinning (including DB header binding & rejecting caller nonce overrides),
        // ExecutionId check (FC-01), Chain rules (FC-08), & Codehash/Proxy verification (FC-02).
        validate_bundle_context(bundle, req, &self.backend)?;
        let witness_pinning = if self.backend.pinned_header().is_some() {
            WitnessPinningStatus::Pinned
        } else {
            WitnessPinningStatus::Unpinned
        };
        let mut chain_sim = ChainSimulator::for_header(
            req.header,
            req.block_mode,
            req.beneficiary,
            req.base_l1_fee_config.clone(),
        )?
        .with_prevrandao(req.prevrandao);

        if let ChainSimulator::ArbitrumOne(ctx) = &mut chain_sim {
            let quote = match (&self.gas_quote, &self.backend) {
                (Some(quote), _) => *quote,
                (None, SimBackendDb::ErpcFork(db)) => db.pinned_gas_quote()?,
                (None, SimBackendDb::OfflineWitness(_)) => {
                    return Err(SimError::ContextMismatch(
                        "offline Arbitrum simulation requires a pinned Nitro gas quote".to_owned(),
                    ));
                }
            };
            if quote.chain != req.header.chain
                || quote.block_number != req.header.block_number
                || quote.block_hash != req.header.block_hash
                || !matches!(quote.da_model, RollupDaModel::ArbitrumNitro { .. })
            {
                return Err(SimError::ContextMismatch(
                    "Nitro gas quote does not match the pinned simulation block".to_owned(),
                ));
            }
            ctx.da_model = Some(quote.da_model);
        }

        let mut overlay = self.backend.into_candidate_overlay();
        let prestate = verify_pre_state_contracts(&chain_sim, &overlay, bundle, req)?;

        // Step 2: Pre-state observation (native ETH, ERC-20 balanceOf & allowance via REVM eth_call).
        let tracked_accounts = collect_tracked_accounts(bundle, req);
        let mut pre = observe_state_snapshot(&chain_sim, &overlay, &tracked_accounts, req)?;
        let pre_overlay = overlay.clone();

        // Step 3: Execute exact immutable sealed transactions verbatim with (HpmInspector, AccessListInspector).
        let concrete_calls = materialize_exact_lowered_calls(bundle)?;
        let executed = execute_calls_on_overlay(
            &chain_sim,
            &mut overlay,
            bundle,
            &concrete_calls,
            req.max_call_frames,
            balance_range.map(|range| (range, req.tracked_balances.as_slice())),
        )?;

        // Step 4-7: Post-state diffing (including auto-discovery of EVERY custody ERC-20 token
        // touched by committed Transfer logs — M14!), revert/event decoding, scam/drain guards, &
        // cryptographic certificate.
        let mut post = observe_state_snapshot(&chain_sim, &overlay, &tracked_accounts, req)?;
        let custody_accounts = collect_managed_custody_accounts(bundle, req);
        let committed_transfers = extract_erc20_transfers(&executed.committed_logs);
        let balance_of_failures = discover_custody_erc20_balances(
            &chain_sim,
            &pre_overlay,
            &overlay,
            &custody_accounts,
            &committed_transfers,
            &mut pre.erc20,
            &mut post.erc20,
        );
        assemble_simulation_output(
            AssembleContext {
                bundle,
                req,
                chain_sim: &chain_sim,
                pre_overlay: &pre_overlay,
                post_overlay: &overlay,
                concrete_calls: &concrete_calls,
                observed: &ObservedStates { pre, post },
                balance_of_failures: &balance_of_failures,
                witness_pinning,
            },
            executed,
            prestate,
        )
    }
}
