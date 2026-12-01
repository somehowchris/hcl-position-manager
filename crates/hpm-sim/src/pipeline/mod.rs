//! 7-Step Local REVM Simulation Pipeline executing exact concrete [`LoweredBundle`] artifacts
//! without re-lowering (`SPEC-03 §3.1`, `FC-01`/`FC-02`/`FC-08`/`FC-10`).
#![deny(clippy::arithmetic_side_effects)]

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
}

impl Simulator {
    /// Creates a new [`Simulator`] backed by `backend` (`OfflineWitness` or `ErpcFork`).
    #[must_use]
    pub const fn new(backend: SimBackendDb) -> Self {
        Self { backend }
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
        // Step 1: Context pinning (including DB header binding & rejecting caller nonce overrides),
        // ExecutionId check (FC-01), Chain rules (FC-08), & Codehash/Proxy verification (FC-02).
        validate_bundle_context(bundle, req, &self.backend)?;
        let witness_pinning = if self.backend.pinned_header().is_some() {
            WitnessPinningStatus::Pinned
        } else {
            WitnessPinningStatus::Unpinned
        };
        let chain_sim = ChainSimulator::for_header(
            req.header,
            req.block_mode,
            req.beneficiary,
            req.base_l1_fee_config.clone(),
        )?
        .with_prevrandao(req.prevrandao);

        let mut overlay = self.backend.into_candidate_overlay();
        let verification_receipts = verify_pre_state_contracts(&chain_sim, &overlay, bundle, req)?;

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
        let output = assemble_simulation_output(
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
            verification_receipts,
        )?;

        // M15: Before issuing ANY live `ErpcForkDb` SimulationCertificate, live-revalidate that the
        // pinned block header is STILL canonical on upstream RPC (even on 100% cache hits!).
        if output.report.certificate.is_some() {
            self.backend.verify_canonical_before_certification()?;
        }
        Ok(output)
    }
}
