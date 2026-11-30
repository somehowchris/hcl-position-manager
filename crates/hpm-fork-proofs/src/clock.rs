//! The fork's chain clock (ADR-003 amendment 1, design §11.4).
//!
//! This is the only module in the workspace that issues clock RPCs. [`ChainClock`] moves a fork's
//! time forward only (`evm_increaseTime` immediately followed by `evm_mine`) and mines empty
//! blocks (`evm_mine`). It talks only to the loopback node the harness spawned, never to eRPC
//! (whose method allowlist rejects `evm_*`) or to a shared or remote endpoint.
//!
//! Every advance is tied to a named gate and shows it from both sides ([`GateEvidence`]). The
//! clock observes the gate through a [`GateProbe`] before it moves time and refuses to move when
//! the gate is not in its "before" state; after the advance it checks the "after" state. The
//! returned [`ClockAdvance`] records the gate, the seconds advanced and the block number and
//! timestamp before and after, and is logged.
//!
//! [`ChainTime`] carries the head's time to the broadcasters of the runtimes the harness builds,
//! so approval expiry and leases follow the chain after an advance.

use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, Bytes, Selector, U256};
use alloy_rpc_client::RpcClient;
use alloy_rpc_types_eth::{TransactionInput, TransactionRequest};
use alloy_sol_types::SolError;
use hpm_exec::BroadcastClock;
use hpm_rpc::build_strict_erpc_http_client;
use url::{Host, Url};

use crate::error::ForkProofError;
use crate::harness::EphemeralAnvilHarness;

/// Moves the time of the next mined block forward (ADR-003 C1).
const INCREASE_TIME: &str = "evm_increaseTime";

/// Mines one block (ADR-003 C1).
const MINE: &str = "evm_mine";

/// The fork's chain-head time, shared with the broadcasters of the runtimes the harness builds.
///
/// Seeded with the head timestamp when the node starts and moved forward only by [`ChainClock`],
/// this is the in-process counterpart of the runtime's `ClockSource::ChainHead` (DD-35).
#[derive(Debug)]
pub struct ChainTime(Arc<AtomicU64>);

impl ChainTime {
    pub(crate) fn starting_at(unix_secs: u64) -> Self {
        Self(Arc::new(AtomicU64::new(unix_secs)))
    }

    /// The chain-head time in Unix seconds.
    #[must_use]
    pub fn now_unix_secs(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }

    /// Moves the time to `unix_secs` if that is later; chain time never moves back.
    pub(crate) fn observe_head(&self, unix_secs: u64) {
        self.0.fetch_max(unix_secs, Ordering::SeqCst);
    }

    /// A broadcaster clock that reads this chain time.
    pub(crate) fn broadcast_clock(&self) -> BroadcastClock {
        BroadcastClock::Deterministic(Arc::clone(&self.0))
    }
}

/// A block's number and timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct BlockStamp {
    /// Block number.
    pub number: u64,
    /// Block timestamp in Unix seconds.
    pub timestamp: u64,
}

impl BlockStamp {
    /// The stamp of block `number` mined at `timestamp`.
    #[must_use]
    pub const fn new(number: u64, timestamp: u64) -> Self {
        Self { number, timestamp }
    }
}

impl fmt::Display for BlockStamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "block {} at {}", self.number, self.timestamp)
    }
}

/// The named gate a clock advance crosses, and what crossing it looks like.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateEvidence {
    /// Gate name for the proof log, such as `allocation cooldown`.
    pub name: &'static str,
    /// What the gate shows before and after the advance.
    pub direction: GateDirection,
}

/// What a gate shows on each side of a clock advance (ADR-003 C5).
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "ADR-003 C5 admits exactly these three gate kinds"
)]
pub enum GateDirection {
    /// A protocol time gate (an allocation cooldown, a term-extension week): the gated call
    /// reverts with the expected error before the advance and succeeds after it.
    OpensAfter(RevertExpectation),
    /// An approval deadline (the guard's `DeadlineExpired`): the gated call succeeds before the
    /// advance and reverts with the expected error after it.
    ClosesAfter(RevertExpectation),
    /// A policy threshold for rewards that accrue per second: `hpm plan` shows `plan_before`
    /// before the advance and `plan_after` after it.
    ThresholdCrossed {
        /// The plan before the advance.
        plan_before: PlanExpectation,
        /// The plan after the advance.
        plan_after: PlanExpectation,
    },
}

impl GateDirection {
    /// The gate kind for the proof log.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::OpensAfter(_) => "opens after",
            Self::ClosesAfter(_) => "closes after",
            Self::ThresholdCrossed { .. } => "threshold crossed",
        }
    }

    /// Whether `observed` is what this gate must show on `side` of the advance.
    #[must_use]
    pub fn shows(&self, side: GateSide, observed: &GateObservation) -> bool {
        self.expected(side).matches(observed)
    }

    /// What this gate must show on `side`, for refusals and the proof log.
    #[must_use]
    pub fn expectation(&self, side: GateSide) -> String {
        self.expected(side).to_string()
    }

    const fn expected(&self, side: GateSide) -> Expected {
        match (self, side) {
            (Self::OpensAfter(revert), GateSide::Before)
            | (Self::ClosesAfter(revert), GateSide::After) => Expected::Revert(*revert),
            (Self::OpensAfter(_), GateSide::After) | (Self::ClosesAfter(_), GateSide::Before) => {
                Expected::Success
            }
            (Self::ThresholdCrossed { plan_before, .. }, GateSide::Before) => {
                Expected::Plan(*plan_before)
            }
            (Self::ThresholdCrossed { plan_after, .. }, GateSide::After) => {
                Expected::Plan(*plan_after)
            }
        }
    }

    /// A threshold gate must change the plan; the other kinds always cross by construction.
    fn crosses(&self) -> bool {
        match self {
            Self::OpensAfter(_) | Self::ClosesAfter(_) => true,
            Self::ThresholdCrossed {
                plan_before,
                plan_after,
            } => plan_before != plan_after,
        }
    }
}

/// What a gate must show on one side of an advance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expected {
    Revert(RevertExpectation),
    Success,
    Plan(PlanExpectation),
}

impl Expected {
    fn matches(self, observed: &GateObservation) -> bool {
        match (self, observed) {
            (Self::Revert(revert), GateObservation::Reverted { data }) => revert.matches(data),
            (Self::Success, GateObservation::Succeeded) => true,
            (Self::Plan(plan), GateObservation::Plan(seen)) => plan == *seen,
            _ => false,
        }
    }
}

impl fmt::Display for Expected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Revert(revert) => write!(f, "a revert with {revert}"),
            Self::Success => f.write_str("success"),
            Self::Plan(plan) => write!(f, "a plan with {plan}"),
        }
    }
}

/// A side of a clock advance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "an advance has exactly two sides")]
pub enum GateSide {
    /// At the head before the advance.
    Before,
    /// At the head the advance mined.
    After,
}

impl fmt::Display for GateSide {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Before => "before",
            Self::After => "after",
        })
    }
}

/// The custom error a gated call reverts with, identified by its selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RevertExpectation {
    /// Error signature for the proof log, such as `CooldownActive()`.
    pub error: &'static str,
    /// The error's 4-byte selector, such as `0xaa9a98df`.
    pub selector: Selector,
}

impl RevertExpectation {
    /// Expects the error `error` with `selector`.
    #[must_use]
    pub const fn new(error: &'static str, selector: [u8; 4]) -> Self {
        Self {
            error,
            selector: Selector::new(selector),
        }
    }

    /// Expects the Solidity custom error `E`.
    #[must_use]
    pub const fn of<E: SolError>() -> Self {
        Self::new(E::SIGNATURE, E::SELECTOR)
    }

    /// Whether revert `data` carries this error.
    #[must_use]
    pub fn matches(&self, data: &[u8]) -> bool {
        data.starts_with(self.selector.as_slice())
    }
}

impl fmt::Display for RevertExpectation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.error, self.selector)
    }
}

/// Whether `hpm plan` has the gated action due.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a threshold is either crossed or not"
)]
pub enum PlanExpectation {
    /// The plan holds no due action for the gate (for example "no changes").
    NothingDue,
    /// The plan holds the gated action (for example a harvest).
    Due,
}

impl fmt::Display for PlanExpectation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NothingDue => "nothing due",
            Self::Due => "the gated action due",
        })
    }
}

/// What a [`GateProbe`] saw at a head.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "one observation per GateDirection shape"
)]
pub enum GateObservation {
    /// The gated call succeeded.
    Succeeded,
    /// The gated call reverted with `data`.
    Reverted {
        /// Revert data (selector and arguments; empty for a bare `revert()`).
        data: Bytes,
    },
    /// The plan's state for the gated action.
    Plan(PlanExpectation),
}

impl fmt::Display for GateObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Succeeded => f.write_str("success"),
            Self::Reverted { data } => write!(f, "a revert with data {data}"),
            Self::Plan(plan) => write!(f, "a plan with {plan}"),
        }
    }
}

/// Observes a gate at the clock's current head.
///
/// [`CallProbe`] covers protocol time gates and deadlines; a scenario driver implements it for
/// threshold gates by running `hpm plan`.
pub trait GateProbe {
    /// Observes the gate at `clock`'s current head.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError`] when the gate cannot be observed (an RPC failure, a plan that
    /// does not run); a revert of the gated call is an observation, not an error.
    fn observe(
        &self,
        clock: &ChainClock<'_>,
    ) -> impl Future<Output = Result<GateObservation, ForkProofError>> + Send;
}

/// Observes a gate by `eth_call`ing the gated call at the latest block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallProbe {
    /// Caller.
    pub from: Address,
    /// Called contract.
    pub to: Address,
    /// Calldata.
    pub input: Bytes,
    /// Native value sent.
    pub value: U256,
}

impl CallProbe {
    /// A call from `from` to `to` with `input` and no value.
    #[must_use]
    pub const fn new(from: Address, to: Address, input: Bytes) -> Self {
        Self {
            from,
            to,
            input,
            value: U256::ZERO,
        }
    }
}

impl GateProbe for CallProbe {
    fn observe(
        &self,
        clock: &ChainClock<'_>,
    ) -> impl Future<Output = Result<GateObservation, ForkProofError>> + Send {
        clock.call(self)
    }
}

/// One clock advance and its evidence, as the proof log records it (ADR-003 C5).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClockAdvance {
    /// The gate the advance crossed.
    pub gate: GateEvidence,
    /// Seconds requested.
    pub seconds: u64,
    /// The head before the advance.
    pub before: BlockStamp,
    /// The block the advance mined.
    pub after: BlockStamp,
    /// The gate as observed before the advance.
    pub observed_before: GateObservation,
    /// The gate as observed after the advance.
    pub observed_after: GateObservation,
}

impl fmt::Display for ClockAdvance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "gate `{}` ({}): advanced {} s from {} to {}; before: {}; after: {}",
            self.gate.name,
            self.gate.direction.kind(),
            self.seconds,
            self.before,
            self.after,
            self.observed_before,
            self.observed_after
        )
    }
}

/// Why the chain clock refused a move.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ClockRefusal {
    /// Time moves forward by at least one second (ADR-003 C2).
    #[error("gate `{gate}`: an advance moves time forward by at least one second")]
    ZeroAdvance {
        /// The gate.
        gate: &'static str,
    },
    /// Mining zero blocks is not a clock move.
    #[error("mining zero blocks is not a clock move")]
    ZeroBlocks,
    /// Clock RPCs go only to the loopback node the harness spawned (ADR-003 C3).
    #[error("clock RPCs go only to a loopback node, not {url}")]
    NotLoopback {
        /// The refused endpoint.
        url: String,
    },
    /// A threshold gate whose plan does not change is not crossed by the advance.
    #[error("gate `{gate}`: a threshold gate must change the plan across the advance")]
    NotACrossing {
        /// The gate.
        gate: &'static str,
    },
    /// The gate did not show its expected state (ADR-003 C5). Before the advance this refusal
    /// leaves the clock untouched.
    #[error("gate `{gate}` not shown {side} the advance: expected {expected}, observed {observed}")]
    GateNotShown {
        /// The gate.
        gate: &'static str,
        /// The side that failed.
        side: GateSide,
        /// What the gate had to show.
        expected: String,
        /// What it showed.
        observed: String,
    },
    /// The node did not mine exactly the requested blocks.
    #[error("expected the head at block {expected}, the node is at block {found}")]
    BlockCount {
        /// Expected head number.
        expected: u64,
        /// Actual head number.
        found: u64,
    },
    /// The mined block's timestamp is not at least the previous one plus the advance.
    #[error("an advance of {secs} s from timestamp {before} mined timestamp {after}")]
    ShortAdvance {
        /// Seconds requested.
        secs: u64,
        /// Timestamp before.
        before: u64,
        /// Timestamp mined.
        after: u64,
    },
}

/// The fork's clock, bound to one harness node (ADR-003 amendment 1).
pub struct ChainClock<'h> {
    harness: &'h EphemeralAnvilHarness,
    rpc: RpcClient,
}

impl fmt::Debug for ChainClock<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChainClock")
            .field("node", &self.harness.rpc_url().as_str())
            .finish_non_exhaustive()
    }
}

impl<'h> ChainClock<'h> {
    /// The clock of `harness`'s node, over a raw client on its loopback URL.
    ///
    /// # Errors
    ///
    /// Returns [`ClockRefusal::NotLoopback`] for a node that is not on a loopback address, or
    /// [`ForkProofError::Rpc`] when the HTTP client cannot be built.
    pub fn new(harness: &'h EphemeralAnvilHarness) -> Result<Self, ForkProofError> {
        let url = harness.rpc_url();
        require_loopback(url)?;
        let endpoint = Url::parse(url.as_str()).map_err(|e| ForkProofError::AnvilProcess {
            detail: format!("invalid loopback node url {url}: {e}"),
        })?;
        Ok(Self {
            harness,
            rpc: RpcClient::new_http_with_client(build_strict_erpc_http_client()?, endpoint),
        })
    }

    /// The node's latest block.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::Rpc`] when the head cannot be read.
    pub async fn head(&self) -> Result<BlockStamp, ForkProofError> {
        let header = self.harness.latest_header().await?;
        Ok(BlockStamp::new(header.block_number, header.timestamp))
    }

    /// Advances the chain by `secs` seconds across `gate`: observes the gate with `probe`, refuses
    /// unless it shows its "before" state, calls `evm_increaseTime(secs)` then `evm_mine`, checks
    /// that exactly one block was mined at least `secs` later, and observes the gate's "after"
    /// state. The returned record is also logged.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::Clock`] for a zero advance, a threshold gate that does not
    /// change the plan, a gate not shown on either side, or a node that did not mine as asked;
    /// RPC and probe failures pass through. Every refusal raised before the advance leaves the
    /// chain untouched.
    pub async fn advance<P: GateProbe + Sync>(
        &self,
        secs: u64,
        gate: GateEvidence,
        probe: &P,
    ) -> Result<ClockAdvance, ForkProofError> {
        if secs == 0 {
            return Err(ClockRefusal::ZeroAdvance { gate: gate.name }.into());
        }
        if !gate.direction.crosses() {
            return Err(ClockRefusal::NotACrossing { gate: gate.name }.into());
        }
        let before = self.head().await?;
        let observed_before = probe.observe(self).await?;
        require_shown(&gate, GateSide::Before, &observed_before)?;

        self.raw(INCREASE_TIME, [secs]).await?;
        self.raw(MINE, [(); 0]).await?;
        let after = self.head().await?;
        check_advance(before, after, secs)?;
        self.harness.chain_time().observe_head(after.timestamp);

        let observed_after = probe.observe(self).await?;
        require_shown(&gate, GateSide::After, &observed_after)?;
        let advance = ClockAdvance {
            gate,
            seconds: secs,
            before,
            after,
            observed_before,
            observed_after,
        };
        tracing::info!(target: "hpm_fork_proofs::clock", "{advance}");
        Ok(advance)
    }

    /// Mines `blocks` empty blocks with `evm_mine`, without moving time (local-fork settlement:
    /// one block per `apply.awaiting_depth`). Returns the new head.
    ///
    /// # Errors
    ///
    /// Returns [`ClockRefusal::ZeroBlocks`] for zero blocks, [`ClockRefusal::BlockCount`] when
    /// the head did not move by exactly `blocks`; RPC failures pass through.
    pub async fn mine(&self, blocks: u64) -> Result<BlockStamp, ForkProofError> {
        if blocks == 0 {
            return Err(ClockRefusal::ZeroBlocks.into());
        }
        let before = self.head().await?;
        for _ in 0..blocks {
            self.raw(MINE, [(); 0]).await?;
        }
        let after = self.head().await?;
        let expected = before.number.saturating_add(blocks);
        if after.number != expected {
            return Err(ClockRefusal::BlockCount {
                expected,
                found: after.number,
            }
            .into());
        }
        self.harness.chain_time().observe_head(after.timestamp);
        Ok(after)
    }

    /// `eth_call`s `probe` at the latest block; a revert is an observation.
    async fn call(&self, probe: &CallProbe) -> Result<GateObservation, ForkProofError> {
        let request = TransactionRequest::default()
            .from(probe.from)
            .to(probe.to)
            .value(probe.value)
            .input(TransactionInput::new(Bytes::clone(&probe.input)));
        let outcome: Result<Bytes, _> = self
            .rpc
            .request("eth_call", (request, BlockNumberOrTag::Latest))
            .await;
        match outcome {
            Ok(_) => Ok(GateObservation::Succeeded),
            Err(err) => match err.as_error_resp() {
                Some(payload) if is_revert(payload.code, &payload.message) => {
                    Ok(GateObservation::Reverted {
                        data: payload.as_revert_data().unwrap_or_default(),
                    })
                }
                _ => Err(ForkProofError::AnvilProcess {
                    detail: format!("gate probe eth_call to {} failed: {err}", probe.to),
                }),
            },
        }
    }

    /// One clock RPC to the loopback node; the result is not needed.
    async fn raw<P>(&self, method: &'static str, params: P) -> Result<(), ForkProofError>
    where
        P: serde::Serialize + Clone + fmt::Debug + Send + Sync + Unpin + 'static,
    {
        let _: serde_json::Value =
            self.rpc
                .request(method, params)
                .await
                .map_err(|e| ForkProofError::AnvilProcess {
                    detail: format!("{method} failed: {e}"),
                })?;
        Ok(())
    }
}

fn require_loopback(url: &Url) -> Result<(), ClockRefusal> {
    let loopback = match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(domain)) => domain == "localhost",
        None => false,
    };
    if loopback {
        Ok(())
    } else {
        Err(ClockRefusal::NotLoopback {
            url: String::from(url.as_str()),
        })
    }
}

fn require_shown(
    gate: &GateEvidence,
    side: GateSide,
    observed: &GateObservation,
) -> Result<(), ClockRefusal> {
    if gate.direction.shows(side, observed) {
        Ok(())
    } else {
        Err(ClockRefusal::GateNotShown {
            gate: gate.name,
            side,
            expected: gate.direction.expectation(side),
            observed: observed.to_string(),
        })
    }
}

/// An advance mines exactly one block, at least `secs` after the previous head (ADR-003 C1, C2).
const fn check_advance(
    before: BlockStamp,
    after: BlockStamp,
    secs: u64,
) -> Result<(), ClockRefusal> {
    let expected = before.number.saturating_add(1);
    if after.number != expected {
        return Err(ClockRefusal::BlockCount {
            expected,
            found: after.number,
        });
    }
    if after.timestamp < before.timestamp.saturating_add(secs) {
        return Err(ClockRefusal::ShortAdvance {
            secs,
            before: before.timestamp,
            after: after.timestamp,
        });
    }
    Ok(())
}

/// JSON-RPC code 3 is an execution revert; some nodes only say so in the message.
fn is_revert(code: i64, message: &str) -> bool {
    code == 3 || message.contains("revert")
}

#[cfg(test)]
mod tests {
    use alloy_sol_types::{SolCall, sol};
    use hpm_lowering::assertDeadlineCall;

    use super::*;
    use crate::fixtures::load_guard_creation_bytecode;
    use crate::harness::workspace_root_dir;
    use crate::node::AnvilLaunchConfig;

    sol! {
        /// The sAERO allocation cooldown error (`0xaa9a98df`).
        error CooldownActive();
        /// `HpmPostConditionGuard`'s deadline error.
        error DeadlineExpired(uint256 nowTs, uint256 deadline);
    }

    const ONE_ETH: U256 = U256::from_limbs([1_000_000_000_000_000_000, 0, 0, 0]);

    /// Initcode of a gate fixture whose runtime reverts with `selector` while
    /// `block.timestamp < opens_at` and succeeds afterwards (32 bytes, hand-assembled).
    fn time_gate_initcode(opens_at: u64, selector: [u8; 4]) -> Bytes {
        let mut runtime = vec![0x67]; // PUSH8 opens_at
        runtime.extend_from_slice(&opens_at.to_be_bytes());
        runtime.extend_from_slice(&[
            0x42, // TIMESTAMP
            0x10, // LT: block.timestamp < opens_at
            0x60, 0x0f, // PUSH1 revert label
            0x57, // JUMPI
            0x00, // STOP: the gate is open
            0x5b, // JUMPDEST
            0x63, // PUSH4 selector
        ]);
        runtime.extend_from_slice(&selector);
        runtime.extend_from_slice(&[
            0x60, 0xe0, 0x1b, // PUSH1 224, SHL
            0x60, 0x00, 0x52, // PUSH1 0, MSTORE
            0x60, 0x04, 0x60, 0x00, 0xfd, // REVERT(0, 4)
        ]);
        assert_eq!(runtime.len(), 32, "fixture runtime length");
        // CODECOPY(0, 12, 32), RETURN(0, 32): the runtime follows this 12-byte prologue.
        let mut initcode = vec![
            0x60, 0x20, 0x60, 0x0c, 0x60, 0x00, 0x39, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];
        initcode.extend_from_slice(&runtime);
        Bytes::from(initcode)
    }

    struct Fixture {
        harness: EphemeralAnvilHarness,
        caller: Address,
    }

    async fn local_node() -> Fixture {
        let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_mainnet())
            .await
            .unwrap();
        let caller = harness.create_funded_eoa(ONE_ETH).await.unwrap().address();
        Fixture { harness, caller }
    }

    async fn deploy(fx: &Fixture, name: &'static str, initcode: Bytes) -> Address {
        let deployer = fx.harness.create_funded_eoa(ONE_ETH).await.unwrap();
        fx.harness
            .deploy_contract_signed(&deployer, name, initcode, 3_000_000)
            .await
            .unwrap()
            .0
    }

    async fn time_gate(fx: &Fixture, clock: &ChainClock<'_>, opens_in: u64) -> CallProbe {
        let opens_at = clock
            .head()
            .await
            .unwrap()
            .timestamp
            .saturating_add(opens_in);
        let gate = deploy(
            fx,
            "TimeGateFixture",
            time_gate_initcode(opens_at, CooldownActive::SELECTOR),
        )
        .await;
        CallProbe::new(fx.caller, gate, Bytes::new())
    }

    fn cooldown() -> GateEvidence {
        GateEvidence {
            name: "allocation cooldown",
            direction: GateDirection::OpensAfter(RevertExpectation::of::<CooldownActive>()),
        }
    }

    fn revert_data(observed: &GateObservation) -> &[u8] {
        match observed {
            GateObservation::Reverted { data } => data,
            GateObservation::Succeeded | GateObservation::Plan(_) => &[],
        }
    }

    /// Reports the plan as due once the head reaches `due_at`, like a per-second accrual.
    struct AccrualPlan {
        due_at: u64,
    }

    impl GateProbe for AccrualPlan {
        async fn observe(&self, clock: &ChainClock<'_>) -> Result<GateObservation, ForkProofError> {
            let head = clock.head().await?;
            Ok(GateObservation::Plan(if head.timestamp >= self.due_at {
                PlanExpectation::Due
            } else {
                PlanExpectation::NothingDue
            }))
        }
    }

    #[tokio::test]
    async fn chain_clock_advance_opens_a_time_gate() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        let probe = time_gate(&fx, &clock, 1_000).await;

        let advance = clock.advance(2_000, cooldown(), &probe).await.unwrap();

        assert_eq!(
            advance.after.number,
            advance.before.number.saturating_add(1),
            "one block"
        );
        assert!(
            advance.after.timestamp >= advance.before.timestamp.saturating_add(2_000),
            "{advance}"
        );
        assert!(
            matches!(&advance.observed_before, GateObservation::Reverted { data } if data.as_ref() == CooldownActive::SELECTOR),
            "{advance}"
        );
        assert_eq!(advance.observed_after, GateObservation::Succeeded);
        assert_eq!(advance.seconds, 2_000);
        assert_eq!(clock.head().await.unwrap(), advance.after);
        assert_eq!(
            fx.harness.chain_time().now_unix_secs(),
            advance.after.timestamp,
            "runtimes read the advanced chain time"
        );
        let log = advance.to_string();
        assert!(
            log.contains("allocation cooldown") && log.contains("opens after"),
            "{log}"
        );
    }

    #[tokio::test]
    async fn chain_clock_advance_closes_the_guard_deadline() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        let guard = deploy(
            &fx,
            "HpmPostConditionGuard",
            load_guard_creation_bytecode(&workspace_root_dir()).unwrap(),
        )
        .await;
        let deadline = clock.head().await.unwrap().timestamp.saturating_add(600);
        let probe = CallProbe::new(
            fx.caller,
            guard,
            Bytes::from(
                assertDeadlineCall {
                    deadline: U256::from(deadline),
                }
                .abi_encode(),
            ),
        );
        let gate = GateEvidence {
            name: "approval deadline",
            direction: GateDirection::ClosesAfter(RevertExpectation::of::<DeadlineExpired>()),
        };

        let advance = clock.advance(1_200, gate, &probe).await.unwrap();

        assert_eq!(advance.observed_before, GateObservation::Succeeded);
        let decoded = DeadlineExpired::abi_decode(revert_data(&advance.observed_after)).unwrap();
        assert_eq!(decoded.deadline, U256::from(deadline));
        assert_eq!(decoded.nowTs, U256::from(advance.after.timestamp));
    }

    #[tokio::test]
    async fn chain_clock_advance_crosses_a_policy_threshold() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        let probe = AccrualPlan {
            due_at: clock.head().await.unwrap().timestamp.saturating_add(3_600),
        };
        let gate = GateEvidence {
            name: "compounding threshold",
            direction: GateDirection::ThresholdCrossed {
                plan_before: PlanExpectation::NothingDue,
                plan_after: PlanExpectation::Due,
            },
        };

        let advance = clock.advance(3_600, gate, &probe).await.unwrap();

        assert_eq!(
            advance.observed_before,
            GateObservation::Plan(PlanExpectation::NothingDue)
        );
        assert_eq!(
            advance.observed_after,
            GateObservation::Plan(PlanExpectation::Due)
        );
    }

    #[tokio::test]
    async fn chain_clock_refuses_a_zero_advance_without_moving() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        let probe = time_gate(&fx, &clock, 1_000).await;
        let head = clock.head().await.unwrap();

        let err = clock.advance(0, cooldown(), &probe).await.unwrap_err();

        assert!(
            matches!(
                err,
                ForkProofError::Clock(ClockRefusal::ZeroAdvance {
                    gate: "allocation cooldown"
                })
            ),
            "{err}"
        );
        assert_eq!(clock.head().await.unwrap(), head, "chain untouched");
    }

    #[tokio::test]
    async fn chain_clock_refuses_a_gate_not_shown_before_without_moving() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        // Opens at the current head: already open, so an advance would prove nothing.
        let probe = time_gate(&fx, &clock, 0).await;
        let head = clock.head().await.unwrap();

        let err = clock.advance(2_000, cooldown(), &probe).await.unwrap_err();

        assert!(
            matches!(
                &err,
                ForkProofError::Clock(ClockRefusal::GateNotShown { side: GateSide::Before, observed, .. })
                    if observed == "success"
            ),
            "{err}"
        );
        assert_eq!(clock.head().await.unwrap(), head, "chain untouched");
    }

    #[tokio::test]
    async fn chain_clock_refuses_an_advance_that_leaves_the_gate_closed() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        let probe = time_gate(&fx, &clock, 100_000).await;

        let err = clock.advance(100, cooldown(), &probe).await.unwrap_err();

        assert!(
            matches!(
                &err,
                ForkProofError::Clock(ClockRefusal::GateNotShown {
                    side: GateSide::After,
                    ..
                })
            ),
            "{err}"
        );
    }

    #[tokio::test]
    async fn chain_clock_mines_empty_blocks() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        let before = clock.head().await.unwrap();

        let after = clock.mine(3).await.unwrap();

        assert_eq!(after.number, before.number.saturating_add(3));
        assert!(after.timestamp >= before.timestamp, "forward only");
        assert_eq!(clock.head().await.unwrap(), after);
        assert!(matches!(
            clock.mine(0).await.unwrap_err(),
            ForkProofError::Clock(ClockRefusal::ZeroBlocks)
        ));
        assert_eq!(clock.head().await.unwrap(), after, "mine(0) is refused");
    }

    #[test]
    fn chain_clock_refuses_short_or_backward_heads() {
        let before = BlockStamp::new(100, 1_000);
        assert_eq!(
            check_advance(before, BlockStamp::new(101, 1_060), 60),
            Ok(())
        );
        assert_eq!(
            check_advance(before, BlockStamp::new(101, 1_061), 60),
            Ok(())
        );
        assert_eq!(
            check_advance(before, BlockStamp::new(101, 1_059), 60),
            Err(ClockRefusal::ShortAdvance {
                secs: 60,
                before: 1_000,
                after: 1_059
            })
        );
        assert_eq!(
            check_advance(before, BlockStamp::new(101, 999), 60),
            Err(ClockRefusal::ShortAdvance {
                secs: 60,
                before: 1_000,
                after: 999
            }),
            "time never moves back"
        );
        for found in [100, 102] {
            assert_eq!(
                check_advance(before, BlockStamp::new(found, 2_000), 60),
                Err(ClockRefusal::BlockCount {
                    expected: 101,
                    found
                }),
                "exactly one block"
            );
        }
    }

    #[test]
    fn chain_clock_gate_directions_show_both_sides() {
        let cooldown = RevertExpectation::of::<CooldownActive>();
        let reverted = GateObservation::Reverted {
            data: Bytes::copy_from_slice(&CooldownActive::SELECTOR),
        };
        let other_revert = GateObservation::Reverted {
            data: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
        };
        let bare_revert = GateObservation::Reverted { data: Bytes::new() };
        let ok = GateObservation::Succeeded;
        let due = GateObservation::Plan(PlanExpectation::Due);
        let idle = GateObservation::Plan(PlanExpectation::NothingDue);

        let opens = GateDirection::OpensAfter(cooldown);
        assert!(opens.shows(GateSide::Before, &reverted));
        assert!(opens.shows(GateSide::After, &ok));
        for wrong in [&ok, &other_revert, &bare_revert, &due] {
            assert!(!opens.shows(GateSide::Before, wrong), "{wrong}");
        }
        assert!(!opens.shows(GateSide::After, &reverted));

        let closes = GateDirection::ClosesAfter(cooldown);
        assert!(closes.shows(GateSide::Before, &ok));
        assert!(closes.shows(GateSide::After, &reverted));
        assert!(!closes.shows(GateSide::After, &other_revert));
        assert!(!closes.shows(GateSide::Before, &reverted));

        let threshold = GateDirection::ThresholdCrossed {
            plan_before: PlanExpectation::NothingDue,
            plan_after: PlanExpectation::Due,
        };
        assert!(threshold.shows(GateSide::Before, &idle));
        assert!(threshold.shows(GateSide::After, &due));
        assert!(!threshold.shows(GateSide::Before, &due));
        assert!(!threshold.shows(GateSide::After, &ok));
        assert_eq!(
            opens.expectation(GateSide::Before),
            "a revert with CooldownActive() (0xaa9a98df)"
        );
    }

    #[tokio::test]
    async fn chain_clock_refuses_a_threshold_that_does_not_change_the_plan() {
        let fx = local_node().await;
        let clock = ChainClock::new(&fx.harness).unwrap();
        let head = clock.head().await.unwrap();
        for plan in [PlanExpectation::NothingDue, PlanExpectation::Due] {
            let gate = GateEvidence {
                name: "flat threshold",
                direction: GateDirection::ThresholdCrossed {
                    plan_before: plan,
                    plan_after: plan,
                },
            };
            let err = clock
                .advance(60, gate, &AccrualPlan { due_at: 0 })
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    ForkProofError::Clock(ClockRefusal::NotACrossing {
                        gate: "flat threshold"
                    })
                ),
                "{err}"
            );
        }
        assert_eq!(clock.head().await.unwrap(), head, "chain untouched");
    }

    #[test]
    fn chain_clock_talks_only_to_loopback_nodes() {
        for url in [
            "http://127.0.0.1:8545",
            "http://127.9.9.9:1",
            "http://[::1]:8545",
            "http://localhost:8545",
        ] {
            assert_eq!(require_loopback(&Url::parse(url).unwrap()), Ok(()), "{url}");
        }
        for url in [
            "https://mainnet.base.org",
            "http://10.0.0.7:8545",
            "http://erpc.internal:4000/main/evm/8453",
            "http://[2001:db8::1]:8545",
        ] {
            assert!(
                matches!(
                    require_loopback(&Url::parse(url).unwrap()),
                    Err(ClockRefusal::NotLoopback { .. })
                ),
                "{url}"
            );
        }
    }

    #[test]
    fn chain_clock_reverts_are_recognised_by_code_or_message() {
        assert!(is_revert(3, "execution reverted: custom error 0xaa9a98df"));
        assert!(is_revert(-32_003, "execution reverted"));
        assert!(!is_revert(-32_000, "header not found"));
    }

    #[test]
    fn chain_clock_time_never_moves_back() {
        let time = ChainTime::starting_at(1_000);
        time.observe_head(900);
        assert_eq!(time.now_unix_secs(), 1_000);
        time.observe_head(1_500);
        assert_eq!(time.now_unix_secs(), 1_500);
        let broadcaster_clock = time.broadcast_clock();
        time.observe_head(2_000);
        assert_eq!(
            broadcaster_clock.now_unix_secs().unwrap(),
            2_000,
            "broadcasters follow the chain"
        );
    }
}
