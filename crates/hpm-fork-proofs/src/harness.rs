//! Ephemeral real-EOA Foundry Anvil harness (`ADR-003` / `SPEC-03`).
//!
//! Strictly enforces:
//! - Zero account impersonation and zero balance, storage, code or nonce cheats: the node is
//!   launched only with the flags of [`crate::node::launch_args`], and the only clock control is
//!   [`crate::clock::ChainClock`] (ADR-003 amendment 1).
//! - ALL local EOA funding transfers, contract deployments, competing transactions, and `DeFi`
//!   execution bundles are real ECDSA-signed EIP-1559 transactions (`eth_sendRawTransaction`)
//!   signed strictly through `hpm-exec` (`ExecutionSigner`, `sign_eoa_tx_to_raw_rlp`, `Broadcaster`).
//! - Ephemeral `anvil` child processes bind `127.0.0.1:<free_port>` (retrying when another process
//!   takes the port first), are spoken to only after they report that listener themselves, and
//!   stop on `Drop` with `SIGTERM`, then `SIGKILL` after a grace period, so zero orphan processes
//!   linger and Foundry can write its fork RPC cache.
//! - Every request reaches the node through the harness's [`crate::NodeLink`], which talks only to
//!   the child it started and sends only the closed method set of [`crate::NodeMethod`]; the
//!   clients a proof gets from the harness talk to a loopback gateway in front of that link
//!   ([`EphemeralAnvilHarness::rpc_url`]), which serves reads, and signed sends only under the
//!   harness's [`crate::WritePermit`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy_consensus::TxEip1559;
use alloy_eips::eip2930::AccessList;
use alloy_eips::{BlockId, BlockNumberOrTag, RpcBlockHash};
use alloy_primitives::{Address, B256, Bytes as AlloyBytes, TxKind, U256, address, keccak256};
use alloy_rpc_types_eth::{TransactionInput, TransactionReceipt, TransactionRequest};
use alloy_sol_types::SolCall;
use hpm_domain::{
    AssetId, BorrowAuthority, Bps, Chain, ExecutionTarget, HealthBand, MandateMode,
    MetamorphicPolicy, ProtocolId, RawCalldataPolicy, RiskMandate,
};
use hpm_exec::{
    Broadcaster, ExecutionJournal, ExecutionMode, ExecutionSigner, LocalPrivateKeySigner,
    ReconciliationOutcome, sign_eoa_tx_to_raw_rlp,
};
use hpm_execution_ir::{SealedCodePin, SealedProxyExpectation};
use hpm_lowering::{
    AtomicityRequirement, BalanceFloorCheck, CallFailureMode, CallKind, CallerContextRequirement,
    CodehashCheck, LoweringCall, LoweringRequest, PostConditionBundle, ReturnCaptureMode,
    SafeErc20ReturnPolicy, build_post_condition_guard_spec,
};
use hpm_registry::ContractRegistry;
use hpm_rpc::{
    ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode, SnapshotHeader,
    validate_erpc_url,
};
use hpm_runtime::{
    ApprovalGrant, ExecuteApprovedRequest, ExecutionSigningInput, HpmRuntime,
    LowerAndSimulateRequest, RuntimeConfig, SimulationContextInput,
};
use hpm_sim::{
    AssetBasePrice, BASE_L1_BLOCK_PREDEPLOY, BaseL1BlockInfo, BaseL1FeeConfig, BaseSimContext,
    EnvelopeFeeInput, PostConditionEnforcement, RegistryEnforcement, SimulationBlockMode,
    TrackedBalanceQuery, encode_placeholder_eip1559_envelope,
};
use tempfile::TempDir;
use url::Url;

use crate::abi::{allowanceCall, balanceOfCall, deposit_0Call, transferCall};
use crate::accounts::{ANVIL_GENESIS_ACCOUNT0_KEY_HEX, ProofRole, admit_account};
use crate::clock::{BlockStamp, ChainTime};
use crate::error::ForkProofError;
use crate::fixtures::{
    MULTICALL3_CREATION_HEX, WETH9_CREATION_HEX, build_erc4626_vault_initcode, decode_hex_bytecode,
};
use crate::gateway::Gateway;
use crate::guard::ensure_guard;
use crate::link::{
    LinkError, NodeLink, NodeMethod, Retirement, decode, listener_inspection_available,
};
use crate::node::{
    AnvilLaunchConfig, ForkSource, Frozen, NodeProcess, PinnedForkBlock, PollBackoff, Stopped,
    lost_port_race,
};
use crate::pins::NodeExecutable;
use crate::writes::{ChainWrites, WritePermit, WriteRefusal, WriteTurn, submit};

/// Ports tried before the harness gives up on the loopback port race.
const PORT_ATTEMPTS: u8 = 5;

/// Gas limit of every proof transaction [`EphemeralAnvilHarness::send_ok`] sends.
///
/// Funding transactions use it too (design §11.3): node estimates for router swaps came out too
/// low in the DS-0 spike, and a low estimate fails as out of gas.
pub const PROOF_TX_GAS_LIMIT: u64 = 5_000_000;

/// Maximum polling interval when waiting for a transaction receipt.
const RECEIPT_POLL_CAP_MS: u64 = 25;

/// Maximum polling interval when waiting for node startup readiness.
const READY_POLL_CAP_MS: u64 = 20;

/// How long the harness waits for a receipt from a node without an upstream.
const LOCAL_RECEIPT_TIMEOUT: Duration = Duration::from_secs(15);

/// How long the harness waits for a receipt from a fork, where each account and slot a
/// transaction touches first is an upstream read (one router swap took 14 s on a cold RPC cache in
/// the DS-0 spike).
const FORK_RECEIPT_TIMEOUT: Duration = Duration::from_secs(120);

/// Canonical Ethereum Mainnet WETH9 address (`contracts/manifest.toml`).
pub const CANONICAL_MAINNET_WETH9: Address = address!("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");

/// Canonical Base Mainnet WETH9 predeploy address (`contracts/manifest.toml`).
pub const CANONICAL_BASE_WETH9: Address = address!("0x4200000000000000000000000000000000000006");

/// Canonical Multicall3 address deployed identically across Ethereum Mainnet and Base.
pub const CANONICAL_MULTICALL3: Address = address!("0xcA11bde05977b3631167028862bE2a173976CA11");

/// Deployed on-chain contract addresses & pinned runtime `keccak256` codehashes for the
/// deterministic real-EOA fork proof environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeployedProofSuite {
    /// `HpmPostConditionGuard` at its CREATE2 address
    /// ([`hpm_execution_ir::guard_artifact::HPM_POST_CONDITION_GUARD_ADDRESS`]).
    pub guard: Address,
    /// Verified runtime codehash of `guard` (`== CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH`).
    pub guard_codehash: B256,
    /// Deployed real compiled `Multicall3` address.
    pub multicall3: Address,
    /// Verified runtime codehash of `multicall3`.
    pub multicall3_codehash: B256,
    /// Deployed real compiled `WETH9` address.
    pub weth: Address,
    /// Verified runtime codehash of `weth`.
    pub weth_codehash: B256,
    /// Deployed real compiled `ERC-4626` vault over `weth`.
    pub vault: Address,
    /// Verified runtime codehash of `vault`.
    pub vault_codehash: B256,
}

/// Live fork proof summary returned by [`run_live_rpc_fork_proof`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveForkProofReport {
    /// Target forked chain (`EthereumMainnet` or `Base`).
    pub chain: Chain,
    /// Pinned fork block height prior to submitting the user's transaction.
    pub pre_block_number: u64,
    /// Freshly generated real EOA funded via signed genesis transfer.
    pub fresh_eoa: Address,
    /// Deployed real `HpmPostConditionGuard` contract address on the fork.
    pub guard_address: Address,
    /// Canonical `WETH9` address wrapped on the fork.
    pub weth_address: Address,
    /// Verified on-chain transaction hash of the guarded WETH9 wrap bundle.
    pub wrap_tx_hash: B256,
    /// Confirmed block number of the guarded WETH9 wrap bundle.
    pub confirmed_block_number: u64,
    /// Native ETH balance predicted by local REVM `token_deltas` (including gas & Base L1 DA fees).
    pub revm_post_eth: U256,
    /// Actual native ETH balance confirmed on-chain (`== revm_post_eth`, 0-wei parity).
    pub anvil_post_eth: U256,
    /// Wrapped WETH balance predicted by local REVM `token_deltas`.
    pub revm_post_weth: U256,
    /// Wrapped WETH balance confirmed on-chain (`== revm_post_weth`, 0-wei parity).
    pub post_weth_balance: U256,
    /// Gas used in local REVM simulation (`== on-chain receipt gas_used`).
    pub revm_gas_used: u64,
    /// Actual gas used in the mined Anvil receipt.
    pub anvil_gas_used: u64,
}

/// Ephemeral real-EOA Anvil harness providing loopback-validated `ErpcClient`, isolated `hpm-exec`
/// signing, real EIP-1559 EOA funding & contract deployment, and RAII cleanup.
pub struct EphemeralAnvilHarness {
    /// Declared first, so it is dropped first: it retires the link and stops serving the clients
    /// the harness handed out before the node is stopped.
    gateway: Gateway,
    node: NodeProcess,
    link: Arc<NodeLink>,
    writes: Arc<ChainWrites>,
    chain: Chain,
    chain_time: ChainTime,
    receipt_timeout: Duration,
    erpc: Arc<ErpcClient>,
    genesis_signer: ExecutionSigner,
}

impl fmt::Debug for EphemeralAnvilHarness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralAnvilHarness")
            .field("chain", &self.chain)
            .field("rpc_url", &self.gateway.url().as_str())
            .field("node", &self.link)
            .field("genesis_funder", &self.genesis_signer.address())
            .finish_non_exhaustive()
    }
}

impl EphemeralAnvilHarness {
    /// Spawns a fresh ephemeral `anvil` (`cfg.node`, run from the executable
    /// [`crate::AnvilNode::qualify`] returns) on `127.0.0.1:<free_port>` with the flags of
    /// [`crate::node::launch_args`], waits until the child reports listening on that address, and
    /// then until its JSON-RPC serves canonical headers. When the reserved port is taken before
    /// the node binds it, the harness retries on a new port. A pinned fork must then serve
    /// exactly its pinned block as head.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::LaunchConfig`] for an invalid configuration,
    /// [`ForkProofError::NodeBinary`] when a Base-aware build is not the pinned one or the binary
    /// cannot be executed,
    /// [`ForkProofError::ForkPin`] when a pinned fork's head is not the pin,
    /// [`ForkProofError::Timeout`] when the node does not answer within `cfg.startup_timeout`, and
    /// [`ForkProofError::AnvilProcess`] when listener ownership cannot be verified, the node
    /// exits early, or it keeps losing the port race.
    pub async fn spawn(cfg: AnvilLaunchConfig) -> Result<Self, ForkProofError> {
        cfg.validate()?;
        if !listener_inspection_available(Path::new("/proc")) {
            return Err(ForkProofError::AnvilProcess {
                detail: String::from(
                    "fork proofs require Linux /proc listener ownership inspection",
                ),
            });
        }
        // Copying, hashing and running the build blocks; keep it off the async workers.
        let (cfg, qualified) = tokio::task::spawn_blocking(move || {
            let qualified = cfg.node.qualify();
            (cfg, qualified)
        })
        .await
        .map_err(|e| ForkProofError::AnvilProcess {
            detail: format!("node qualification did not finish: {e}"),
        })?;
        let executable = Arc::new(qualified?);
        for attempt in 1..=PORT_ATTEMPTS {
            let port = reserve_loopback_port()?;
            if let Some(harness) = Self::launch(&cfg, &executable, port).await? {
                return Ok(harness);
            }
            tracing::debug!(port, attempt, "anvil lost the loopback port race; retrying");
        }
        Err(ForkProofError::AnvilProcess {
            detail: format!("anvil lost the loopback port race {PORT_ATTEMPTS} times"),
        })
    }

    /// One launch attempt of `executable` on `port`: `None` when the node lost the port race.
    async fn launch(
        cfg: &AnvilLaunchConfig,
        executable: &Arc<NodeExecutable>,
        port: u16,
    ) -> Result<Option<Self>, ForkProofError> {
        let node = NodeProcess::start(cfg, executable, port)?;
        let receipt_timeout = match cfg.source {
            ForkSource::Local { .. } => LOCAL_RECEIPT_TIMEOUT,
            ForkSource::Remote { .. } | ForkSource::Unpinned { .. } => FORK_RECEIPT_TIMEOUT,
        };
        let harness = Self::connect(node, cfg.chain, port, receipt_timeout)?;
        match harness.wait_until_ready(port, cfg.startup_timeout).await? {
            Readiness::Ready => {
                harness.check_fork_pin(&cfg.source).await?;
                harness.node.require_running()?;
                Ok(Some(harness))
            }
            Readiness::LostPortRace => Ok(None),
        }
    }

    /// Builds the link to `node` listening on `port`, the gateway in front of it, the gateway's
    /// client and the genesis funder.
    fn connect(
        node: NodeProcess,
        chain: Chain,
        port: u16,
        receipt_timeout: Duration,
    ) -> Result<Self, ForkProofError> {
        let link = Arc::new(NodeLink::new(node.child(), port));
        let writes = Arc::new(ChainWrites::default());
        let gateway = Gateway::start(Arc::clone(&link), Arc::clone(&writes))?;
        validate_erpc_url(
            gateway.url(),
            chain,
            &ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::AllowLocalForkPath,
        )?;
        let erpc = Arc::new(loopback_erpc_client(chain, gateway.url())?);

        let mut key_hex = String::from(ANVIL_GENESIS_ACCOUNT0_KEY_HEX);
        let genesis_signer = ExecutionSigner::LocalPrivateKey(
            LocalPrivateKeySigner::from_hex_zeroizing(&mut key_hex)?,
        );
        admit_account(genesis_signer.address(), ProofRole::Funder)?;

        Ok(Self {
            gateway,
            node,
            link,
            writes,
            chain,
            chain_time: ChainTime::starting_at(0),
            receipt_timeout,
            erpc,
            genesis_signer,
        })
    }

    /// Returns the configured [`Chain`].
    #[must_use]
    pub const fn chain(&self) -> Chain {
        self.chain
    }

    /// The node's chain time (the latest head timestamp the harness has read), which every runtime
    /// built by [`Self::build_runtime`] reads.
    #[must_use]
    pub const fn chain_time(&self) -> &ChainTime {
        &self.chain_time
    }

    /// The loopback URL handed out for the node: the harness's gateway
    /// (`http://127.0.0.1:<port>/hpm-fork-proofs/<token>`), not the node's own port. It serves
    /// reads and, under [`Self::write_permit`], signed sends, only while the node the harness
    /// started runs, and stops when the harness finishes or is dropped.
    #[must_use]
    pub const fn rpc_url(&self) -> &Url {
        self.gateway.url()
    }

    /// The port of the node the harness started.
    #[cfg(test)]
    pub(crate) fn node_port(&self) -> u16 {
        self.link.port()
    }

    /// The node's own URL, for tests that play another client of the node.
    #[cfg(test)]
    pub(crate) fn node_url(&self) -> Url {
        loopback_url(self.node_port()).expect("the node's loopback URL")
    }

    /// The harness's transport to its node: the only way a request reaches it.
    pub(crate) fn link(&self) -> &NodeLink {
        &self.link
    }

    /// The node's chain writes: the transactions this harness submits, every
    /// [`crate::clock::ChainClock`] move and the runtime broadcasts under a [`WritePermit`] take
    /// turns through it.
    pub(crate) fn chain_writes(&self) -> &ChainWrites {
        &self.writes
    }

    /// The harness's turn to write, once its own node still runs, no permit is held, no advance
    /// is in progress or abandoned, and every transaction submitted earlier has settled.
    pub(crate) async fn write_turn(&self) -> Result<WriteTurn<'_>, ForkProofError> {
        self.node.require_running()?;
        let turn = self.writes.lock(&self.link).await;
        self.freeze_if_unsettled(turn.as_ref().err());
        turn
    }

    /// The write permit a scenario driver holds while the runtimes this harness built broadcast
    /// ([`Self::build_runtime`]): the clients the harness handed out send
    /// `eth_sendRawTransaction` only while it is held. It waits for the harness's turn to write
    /// (every earlier transaction settled first), and while it is held, harness writes and clock
    /// moves are refused ([`WriteRefusal::PermitHeld`]) instead of interleaving with the
    /// broadcasts. Release it with [`WritePermit::release`], which waits for every receipt.
    ///
    /// # Errors
    ///
    /// Returns [`WriteRefusal::PermitHeld`] while another permit is held,
    /// [`crate::ClockRefusal::AdvanceInProgress`] while a clock advance has not shown its gate
    /// after the move, [`crate::ClockRefusal::Unconfirmed`] once one was abandoned,
    /// [`WriteRefusal::Unsettled`] when an earlier transaction never settled, and
    /// [`ForkProofError::AnvilProcess`] once the node the harness started has exited.
    pub async fn write_permit(&self) -> Result<WritePermit<'_>, ForkProofError> {
        self.node.require_running()?;
        let turn = self.writes.permit(&self.link).await;
        self.freeze_if_unsettled(turn.as_ref().err());
        Ok(WritePermit::new(self, turn?))
    }

    /// Waits until every transaction submitted so far shows its receipt.
    pub(crate) async fn settle_writes(&self) -> Result<(), ForkProofError> {
        let settled = self.writes.settle(&self.link).await;
        self.freeze_if_unsettled(settled.as_ref().err());
        settled
    }

    /// A transaction that never settled may still land in any later block: freeze the node (the
    /// link is already retired).
    fn freeze_if_unsettled(&self, err: Option<&ForkProofError>) {
        if let Some(ForkProofError::Write(WriteRefusal::Unsettled { tx_hash })) = err {
            match self.node.freeze() {
                Ok(frozen) => tracing::warn!(
                    %tx_hash,
                    ?frozen,
                    "a submitted transaction never settled; the node is frozen and the harness \
                     refuses every later call"
                ),
                Err(e) => {
                    tracing::error!(
                        %tx_hash,
                        error = %e,
                        "a submitted transaction never settled and the node could not be frozen"
                    );
                }
            }
        }
    }

    /// Refuses an answer just read from the node's port unless the node the harness started is
    /// still running (and so still holds that port).
    pub(crate) fn require_own_answer(&self) -> Result<(), ForkProofError> {
        self.node.require_running()
    }

    /// Retires the link for an abandoned clock write, then freezes the node (`SIGSTOP`, every
    /// thread confirmed stopped), or kills it when the stop cannot be confirmed.
    pub(crate) fn abandon_node(&self, reason: Retirement) -> std::io::Result<Frozen> {
        self.link.retire(reason);
        self.node.freeze()
    }

    /// Ends the proof: checks that no clock advance was abandoned and that the node the harness
    /// started is still running, then stops it with `SIGTERM` (Foundry writes its RPC cache) and
    /// reaps it.
    ///
    /// A node still running at the end has held its port since it reported listening, and a
    /// bound port cannot be bound again, so every answer on that port during the proof (to the
    /// harness, its clock and the runtimes it built) came from that node. Call it at the end of
    /// every proof. Dropping the harness instead stops the node without these checks, on the
    /// dropping thread (up to the 5 s SIGTERM grace); `finish` stops it on the blocking pool.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ClockRefusal::Unconfirmed`] when an advance was abandoned,
    /// [`WriteRefusal::Unsettled`] when a submitted transaction never showed its receipt,
    /// [`ForkProofError::Link`] with [`LinkError::Retired`] when the harness retired its node
    /// for another reason, and [`ForkProofError::AnvilProcess`] when the node exited during the
    /// proof (another process may have answered on its port since) or could not be stopped.
    pub async fn finish(self) -> Result<(), ForkProofError> {
        let usable = self.writes.require_usable();
        let settled = match usable {
            Ok(()) => self.settle_writes().await,
            Err(_) => Ok(()),
        };
        let running = self.node.require_running();
        let retired = self.link.retirement();
        let Self {
            gateway, mut node, ..
        } = self;
        // Revoke every handed-out client before SIGTERM: a terminating anvil may drop its
        // listener before it exits.
        drop(gateway);
        let pid = node.pid();
        let stopped = tokio::task::spawn_blocking(move || node.shut_down())
            .await
            .map_err(|e| ForkProofError::AnvilProcess {
                detail: format!("stopping anvil pid {pid} did not finish: {e}"),
            })?;
        usable?;
        settled?;
        running?;
        if let Some(reason) = retired {
            return Err(LinkError::Retired {
                method: NodeMethod::BlockNumber,
                reason,
            }
            .into());
        }
        match stopped {
            Ok(Stopped::Killed(status) | Stopped::KilledWithoutSigterm(status)) => {
                tracing::warn!(pid, %status, "anvil was killed; its RPC cache was not written");
                Ok(())
            }
            Ok(Stopped::Terminated(_) | Stopped::AlreadyExited(_)) => Ok(()),
            Err(e) => Err(ForkProofError::AnvilProcess {
                detail: format!("failed stopping anvil pid {pid}: {e}"),
            }),
        }
    }

    /// Returns a zero-cost `Arc` handle to the loopback [`ErpcClient`] (through the harness's
    /// gateway, [`Self::rpc_url`]).
    #[must_use]
    pub fn erpc(&self) -> Arc<ErpcClient> {
        Arc::clone(&self.erpc)
    }

    /// Creates a new [`ErpcClient`] bound to this ephemeral Anvil instance through the harness's
    /// gateway (used for constructing an independent [`Broadcaster`]).
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::Rpc`] if constructing the hardened HTTP client fails.
    pub fn build_erpc_client(&self) -> Result<ErpcClient, ForkProofError> {
        loopback_erpc_client(self.chain, self.rpc_url())
    }

    /// Fetches the latest canonical [`SnapshotHeader`] from ephemeral Anvil via `hpm-rpc`, and
    /// moves the chain time ([`Self::chain_time`]) to its timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::Rpc`] on JSON-RPC failure, [`ForkProofError::AnvilProcess`]
    /// when the node the harness started has exited (the answer may be another process's), and
    /// [`crate::ClockRefusal::Unconfirmed`] once a clock advance was abandoned.
    pub async fn latest_header(&self) -> Result<SnapshotHeader, ForkProofError> {
        self.writes.require_usable()?;
        let header = self
            .erpc
            .fetch_snapshot_header(self.chain, BlockNumberOrTag::Latest)
            .await;
        // An exit explains any failure, and refuses any answer.
        self.node.require_running()?;
        let header = header?;
        self.chain_time.observe_head(header.timestamp);
        Ok(header)
    }

    /// Generates a brand-new random local EOA strictly inside `hpm-exec` and funds it with
    /// `amount_wei` via a **real ECDSA-signed EIP-1559 ETH transfer (`eth_sendRawTransaction`)**
    /// from Anvil's genesis account #0 (zero impersonation or state cheats).
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError`] on signing, broadcast, or receipt confirmation failure.
    pub async fn create_funded_eoa(
        &self,
        amount_wei: U256,
    ) -> Result<ExecutionSigner, ForkProofError> {
        let fresh = ExecutionSigner::LocalPrivateKey(LocalPrivateKeySigner::random_ephemeral()?);
        self.fund_native(fresh.address(), amount_wei, 21_000)
            .await?;
        Ok(fresh)
    }

    /// Sends `amount_wei` to `recipient` by a **real signed EIP-1559 transfer** with `gas_limit`
    /// from anvil's genesis account #0, the one permitted funder (ADR-003), and returns its
    /// successful receipt.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::AccountRefused`] when `recipient` is an anvil dev account,
    /// [`ForkProofError::AssertionFailed`] when the transfer reverts, and [`ForkProofError`] on
    /// signing, broadcast, or receipt failure.
    pub async fn fund_native(
        &self,
        recipient: Address,
        amount_wei: U256,
        gas_limit: u64,
    ) -> Result<TransactionReceipt, ForkProofError> {
        admit_account(recipient, ProofRole::Recipient)?;
        // The one place dev #0 signs: `connect` admitted it as the funder.
        let receipt = self
            .send_signed(
                &self.genesis_signer,
                TxKind::Call(recipient),
                amount_wei,
                AlloyBytes::new(),
                gas_limit,
            )
            .await?;
        if receipt.status() {
            Ok(receipt)
        } else {
            Err(ForkProofError::AssertionFailed {
                detail: format!(
                    "native funding transfer {} to {recipient} reverted",
                    receipt.transaction_hash
                ),
            })
        }
    }

    /// Signs and submits any concrete EIP-1559 transaction (`Call` or `Create`) strictly through
    /// `hpm_exec::sign_eoa_tx_to_raw_rlp` + `eth_sendRawTransaction` and awaits its mined receipt.
    ///
    /// No anvil dev account signs it or is called by it (ADR-003, design §11.3).
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::AccountRefused`] when the signer (as submitter) or the called
    /// account (as recipient) is a dev account, [`ForkProofError::Clock`] with
    /// [`crate::ClockRefusal::AdvanceInProgress`] while a clock advance has not shown its gate
    /// after the move and [`crate::ClockRefusal::Unconfirmed`] once one was abandoned,
    /// [`ForkProofError::AnvilProcess`] once the node the harness started has exited, and
    /// [`ForkProofError`] if nonce/header queries, signing, RPC submission, or receipt polling
    /// fail.
    pub async fn send_signed_eip1559_tx(
        &self,
        signer: &ExecutionSigner,
        to: TxKind,
        value: U256,
        input: AlloyBytes,
        gas_limit: u64,
    ) -> Result<TransactionReceipt, ForkProofError> {
        admit_account(signer.address(), ProofRole::Submitter)?;
        if let TxKind::Call(callee) = to {
            admit_account(callee, ProofRole::Recipient)?;
        }
        self.send_signed(signer, to, value, input, gas_limit).await
    }

    /// Signs and sends one call from `signer` to `to` with [`PROOF_TX_GAS_LIMIT`], under the
    /// account rule of [`Self::send_signed_eip1559_tx`], and returns its receipt once it
    /// succeeded.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::AssertionFailed`] when the transaction reverts, and the errors
    /// of [`Self::send_signed_eip1559_tx`].
    pub async fn send_ok(
        &self,
        signer: &ExecutionSigner,
        to: Address,
        input: AlloyBytes,
        value: U256,
    ) -> Result<TransactionReceipt, ForkProofError> {
        let receipt = self
            .send_signed_eip1559_tx(signer, TxKind::Call(to), value, input, PROOF_TX_GAS_LIMIT)
            .await?;
        if receipt.status() {
            Ok(receipt)
        } else {
            Err(ForkProofError::AssertionFailed {
                detail: format!(
                    "transaction {} from {} to {to} reverted",
                    receipt.transaction_hash,
                    signer.address()
                ),
            })
        }
    }

    /// Signs, submits and awaits one EIP-1559 transaction without the account rule; callers admit
    /// the signer and the callee first. It holds the harness's turn to write until the receipt
    /// is in, and the transaction stays unsettled until then (also when this future is dropped),
    /// so its block never lands inside a clock advance.
    async fn send_signed(
        &self,
        signer: &ExecutionSigner,
        to: TxKind,
        value: U256,
        input: AlloyBytes,
        gas_limit: u64,
    ) -> Result<TransactionReceipt, ForkProofError> {
        let _turn = self.write_turn().await?;
        let header = self.latest_header().await?;
        let nonce = self
            .erpc
            .get_transaction_count_pinned(&header, signer.address())
            .await?;

        let fee_floor = header.base_fee_per_gas.saturating_mul(2).max(2_000_000_000);
        let tx = TxEip1559 {
            chain_id: self.chain.chain_id().0,
            nonce,
            gas_limit,
            max_fee_per_gas: fee_floor,
            max_priority_fee_per_gas: fee_floor,
            to,
            value,
            access_list: AccessList::default(),
            input,
        };
        let signed_tx = sign_eoa_tx_to_raw_rlp(signer, &tx)?;
        let raw_param = AlloyBytes::from(signed_tx.raw_eip2718);
        let params =
            serde_json::to_value((raw_param,)).map_err(|e| ForkProofError::AssertionFailed {
                detail: format!("cannot encode the signed transaction: {e}"),
            })?;
        // Recorded as unsettled and sent on a task of its own: should this future be dropped from
        // here on, the transaction still reaches the node, and the next writer first waits for
        // its receipt.
        let answer = submit(
            &self.link,
            &self.writes,
            signed_tx.tx_hash,
            serde_json::Value::from(1_u8),
            params,
        )
        .await
        .map_err(|e| ForkProofError::AnvilProcess {
            detail: format!("eth_sendRawTransaction did not finish: {e}"),
        })??;
        let tx_hash: B256 = decode(NodeMethod::SendRawTransaction, &answer)?;
        if tx_hash != signed_tx.tx_hash {
            return Err(ForkProofError::AssertionFailed {
                detail: format!(
                    "anvil returned tx_hash {tx_hash} != signed hash {}",
                    signed_tx.tx_hash
                ),
            });
        }
        self.wait_for_receipt(tx_hash, self.receipt_timeout).await
    }

    /// Deploys a contract via a real signed EIP-1559 `CREATE` transaction from `deployer` and
    /// verifies its deployed on-chain runtime bytecode `keccak256`.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::AccountRefused`] when `deployer` is an anvil dev account, and
    /// [`ForkProofError`] if deployment reverts, returns no address, or yields empty code.
    pub async fn deploy_contract_signed(
        &self,
        deployer: &ExecutionSigner,
        contract_name: &'static str,
        initcode: AlloyBytes,
        gas_limit: u64,
    ) -> Result<(Address, B256), ForkProofError> {
        admit_account(deployer.address(), ProofRole::Deployer)?;
        let receipt = self
            .send_signed(deployer, TxKind::Create, U256::ZERO, initcode, gas_limit)
            .await?;
        if !receipt.status() {
            return Err(ForkProofError::DeployFailed {
                contract: contract_name,
                detail: format!("CREATE tx {} reverted on anvil", receipt.transaction_hash),
            });
        }
        let deployed_addr =
            receipt
                .contract_address
                .ok_or_else(|| ForkProofError::DeployFailed {
                    contract: contract_name,
                    detail: String::from("deployment receipt missing contract_address"),
                })?;

        let header = self.latest_header().await?;
        let runtime_code = self
            .erpc
            .get_code_pinned_uncached(&header, deployed_addr)
            .await?;
        if runtime_code.is_empty() {
            return Err(ForkProofError::DeployFailed {
                contract: contract_name,
                detail: format!("deployed contract at {deployed_addr} has empty runtime bytecode"),
            });
        }
        let codehash = keccak256(runtime_code.as_ref());
        Ok((deployed_addr, codehash))
    }

    /// Deploys the complete deterministic proof suite: `HpmPostConditionGuard` by
    /// [`ensure_guard`] against the manifest in `workspace_root`'s `contracts/`, then `Multicall3`,
    /// `WETH9` and the `ERC-4626` fixture vault over `WETH9` via real signed EIP-1559 deployment
    /// transactions from a freshly funded deployer EOA.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::Registry`] when the manifest does not load, the errors of
    /// [`ensure_guard`] when the guard is not the pinned artifact, and [`ForkProofError`] if any
    /// other deployment fails.
    pub async fn deploy_proof_suite(
        &self,
        workspace_root: &Path,
    ) -> Result<DeployedProofSuite, ForkProofError> {
        let registry = ContractRegistry::load_from_dir(&workspace_root.join("contracts"))?;
        let guard = ensure_guard(self, &registry).await?;

        let deployer = self
            .create_funded_eoa(U256::from(2_000_000_000_000_000_000u128))
            .await?;

        let mc3_initcode = AlloyBytes::from(decode_hex_bytecode(MULTICALL3_CREATION_HEX)?);
        let (multicall3, multicall3_codehash) = self
            .deploy_contract_signed(&deployer, "Multicall3", mc3_initcode, 2_000_000)
            .await?;

        let weth_initcode = AlloyBytes::from(decode_hex_bytecode(WETH9_CREATION_HEX)?);
        let (weth, weth_codehash) = self
            .deploy_contract_signed(&deployer, "WETH9", weth_initcode, 2_000_000)
            .await?;

        let vault_initcode = build_erc4626_vault_initcode(weth)?;
        let (vault, vault_codehash) = self
            .deploy_contract_signed(&deployer, "ProofErc4626Vault", vault_initcode, 3_000_000)
            .await?;

        Ok(DeployedProofSuite {
            guard: guard.address,
            guard_codehash: guard.codehash,
            multicall3,
            multicall3_codehash,
            weth,
            weth_codehash,
            vault,
            vault_codehash,
        })
    }

    /// Fetches a confirmed [`TransactionReceipt`] via `eth_getTransactionReceipt`, polling up to
    /// `timeout`.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::Timeout`] if no receipt appears within `timeout`,
    /// [`ForkProofError::AnvilProcess`] once the node the harness started has exited, and
    /// [`ForkProofError::Link`] when the request fails.
    pub async fn wait_for_receipt(
        &self,
        tx_hash: B256,
        timeout: Duration,
    ) -> Result<TransactionReceipt, ForkProofError> {
        self.writes.require_usable()?;
        let start = Instant::now();
        let mut backoff = PollBackoff::new(1, RECEIPT_POLL_CAP_MS);
        loop {
            let Some(remaining) = timeout.checked_sub(start.elapsed()) else {
                return Err(ForkProofError::Timeout {
                    detail: format!("timed out waiting for receipt of tx {tx_hash}"),
                });
            };
            let Ok(maybe) = tokio::time::timeout(
                remaining,
                self.link.request::<_, Option<TransactionReceipt>>(
                    NodeMethod::GetTransactionReceipt,
                    (tx_hash,),
                ),
            )
            .await
            else {
                self.node.require_running()?;
                return Err(ForkProofError::Timeout {
                    detail: format!("timed out waiting for receipt of tx {tx_hash}"),
                });
            };
            self.node.require_running()?;
            if let Some(receipt) = maybe? {
                self.writes.settled(tx_hash);
                return Ok(receipt);
            }
            let Some(sleep_rem) = timeout.checked_sub(start.elapsed()) else {
                return Err(ForkProofError::Timeout {
                    detail: format!("timed out waiting for receipt of tx {tx_hash}"),
                });
            };
            tokio::time::sleep(backoff.next_delay(sleep_rem)).await;
        }
    }

    /// Queries an ERC-20 `balanceOf(account)` pinned strictly to `header`'s EIP-1898 `block_hash`.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError`] if `eth_call` or ABI decoding fails.
    pub async fn query_erc20_balance(
        &self,
        header: &SnapshotHeader,
        token: Address,
        account: Address,
    ) -> Result<U256, ForkProofError> {
        self.writes.require_usable()?;
        let calldata = balanceOfCall { account }.abi_encode();
        let ret = self
            .erpc
            .eth_call_pinned(header, token, bytes::Bytes::from(calldata))
            .await;
        self.node.require_running()?;
        let ret = ret?;
        let decoded = balanceOfCall::abi_decode_returns(ret.as_ref()).map_err(|e| {
            ForkProofError::AssertionFailed {
                detail: format!("failed decoding balanceOf({account}) on {token}: {e}"),
            }
        })?;
        Ok(decoded)
    }

    /// Queries an ERC-20 `allowance(owner, spender)` pinned strictly to `header`.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError`] if `eth_call` or ABI decoding fails.
    pub async fn query_erc20_allowance(
        &self,
        header: &SnapshotHeader,
        token: Address,
        owner: Address,
        spender: Address,
    ) -> Result<U256, ForkProofError> {
        self.writes.require_usable()?;
        let calldata = allowanceCall { owner, spender }.abi_encode();
        let ret = self
            .erpc
            .eth_call_pinned(header, token, bytes::Bytes::from(calldata))
            .await;
        self.node.require_running()?;
        let ret = ret?;
        let decoded = allowanceCall::abi_decode_returns(ret.as_ref()).map_err(|e| {
            ForkProofError::AssertionFailed {
                detail: format!("failed decoding allowance({owner}, {spender}) on {token}: {e}"),
            }
        })?;
        Ok(decoded)
    }

    /// `eth_call`s `input` from `from` to `to` with `value` at the latest block. A revert is an
    /// outcome ([`CallOutcome::Reverted`]), not an error; nothing is mined.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::NodeRpc`] when the node fails the call for another reason.
    pub async fn call(
        &self,
        from: Address,
        to: Address,
        input: AlloyBytes,
        value: U256,
    ) -> Result<CallOutcome, ForkProofError> {
        self.call_at(from, to, input, value, BlockId::latest())
            .await
    }

    /// [`Self::call`] at `block`.
    async fn call_at(
        &self,
        from: Address,
        to: Address,
        input: AlloyBytes,
        value: U256,
        block: BlockId,
    ) -> Result<CallOutcome, ForkProofError> {
        self.writes.require_usable()?;
        let request = TransactionRequest::default()
            .from(from)
            .to(to)
            .value(value)
            .input(TransactionInput::new(input));
        let outcome: Result<AlloyBytes, LinkError> =
            self.link.request(NodeMethod::Call, (request, block)).await;
        self.node.require_running()?;
        match outcome {
            Ok(output) => Ok(CallOutcome::Returned(output)),
            Err(LinkError::Rpc {
                code,
                message,
                data,
                ..
            }) => revert_data(code, data)
                .map(CallOutcome::Reverted)
                .ok_or_else(|| ForkProofError::NodeRpc {
                    method: NodeMethod::Call.name(),
                    detail: format!("error {code}: {message}"),
                }),
            Err(err) => Err(err.into()),
        }
    }

    /// A view read: `eth_call`s `call` from the zero address at the latest block and decodes
    /// what it returns.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::AssertionFailed`] when the call reverts or its output does not
    /// decode, and [`ForkProofError::NodeRpc`] when the node fails the call.
    pub async fn read<C: SolCall + Sync>(
        &self,
        to: Address,
        call: &C,
    ) -> Result<C::Return, ForkProofError> {
        self.read_in(to, call, BlockId::latest()).await
    }

    /// [`Self::read`] at block `at`, named by its hash (EIP-1898, canonical only), so a probe
    /// reads exactly the block a [`crate::ChainClock`] observes.
    ///
    /// # Errors
    ///
    /// As [`Self::read`].
    pub async fn read_at<C: SolCall + Sync>(
        &self,
        to: Address,
        call: &C,
        at: BlockStamp,
    ) -> Result<C::Return, ForkProofError> {
        let block = BlockId::Hash(RpcBlockHash::from_hash(at.hash, Some(true)));
        self.read_in(to, call, block).await
    }

    async fn read_in<C: SolCall + Sync>(
        &self,
        to: Address,
        call: &C,
        block: BlockId,
    ) -> Result<C::Return, ForkProofError> {
        let input = AlloyBytes::from(call.abi_encode());
        match self
            .call_at(Address::ZERO, to, input, U256::ZERO, block)
            .await?
        {
            CallOutcome::Returned(output) => {
                C::abi_decode_returns(&output).map_err(|e| ForkProofError::AssertionFailed {
                    detail: format!("{} of {to} does not decode: {e}", C::SIGNATURE),
                })
            }
            CallOutcome::Reverted(data) => Err(ForkProofError::AssertionFailed {
                detail: format!("{} of {to} reverted with {data}", C::SIGNATURE),
            }),
        }
    }

    /// The calldata of mined transaction `tx_hash` (`eth_getTransactionByHash`), for sizing its
    /// L1 data fee.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::NodeRpc`] when the node cannot return the transaction, and
    /// [`ForkProofError::AssertionFailed`] when it does not know it.
    pub async fn transaction_input(&self, tx_hash: B256) -> Result<AlloyBytes, ForkProofError> {
        self.writes.require_usable()?;
        let found: Result<Option<MinedInput>, LinkError> = self
            .link
            .request(NodeMethod::GetTransactionByHash, (tx_hash,))
            .await;
        self.node.require_running()?;
        found?
            .map(|tx| tx.input)
            .ok_or_else(|| ForkProofError::AssertionFailed {
                detail: format!("the node does not know transaction {tx_hash}"),
            })
    }

    /// The priority fee per gas the node suggests (`eth_maxPriorityFeePerGas`), the default of
    /// design DD-28's fee ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::Link`] or [`ForkProofError::NodeRpc`] when the node does not
    /// answer or the fee does not fit `u128`.
    pub async fn max_priority_fee_per_gas(&self) -> Result<u128, ForkProofError> {
        self.writes.require_usable()?;
        let fee: Result<U256, LinkError> = self
            .link
            .request(NodeMethod::MaxPriorityFeePerGas, [(); 0])
            .await;
        self.node.require_running()?;
        let fee = fee?;
        u128::try_from(fee).map_err(|e| ForkProofError::NodeRpc {
            method: NodeMethod::MaxPriorityFeePerGas.name(),
            detail: format!("{fee} does not fit u128: {e}"),
        })
    }

    /// The native wei the internal calls of mined transaction `tx_hash` sent to `account`, read
    /// from the node's call trace (`debug_traceTransaction` with `callTracer`).
    ///
    /// base-anvil receipts carry no `l1Fee`, so a balance difference cannot tell a native payout
    /// from the gas the account paid (design §11.6); the trace can. The top-level call is the
    /// sender's own and is not counted, and a reverted frame counts nothing, its subcalls
    /// included, since its transfers were rolled back.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError::Link`] when the node cannot trace the transaction, and
    /// [`ForkProofError::AssertionFailed`] when the sum overflows.
    pub async fn native_inflow(
        &self,
        tx_hash: B256,
        account: Address,
    ) -> Result<U256, ForkProofError> {
        self.writes.require_usable()?;
        let params = serde_json::json!([tx_hash, { "tracer": "callTracer" }]);
        let body = self
            .link
            .forward(
                NodeMethod::DebugTraceTransaction,
                &serde_json::Value::from(1_u8),
                params,
            )
            .await;
        self.node.require_running()?;
        let body = body?;
        let inflow = decode_native_inflow_reply(&body, account)?;
        inflow.ok_or_else(|| ForkProofError::AssertionFailed {
            detail: format!("native inflow to {account} in {tx_hash} overflows"),
        })
    }

    /// Builds an [`HpmRuntime`] configured against this ephemeral Anvil node, workspace
    /// `ContractRegistry`, and durable `redb` `Broadcaster` in `journal_path`.
    ///
    /// The broadcaster reads the node's chain time ([`Self::chain_time`]) on every chain and in
    /// every launch mode, so expiry checks follow the fork's head, including after a
    /// [`crate::clock::ChainClock`] advance. The runtime's clients talk to the harness's gateway
    /// ([`Self::rpc_url`]): its reads are served while the node runs, and its broadcasts only
    /// while the proof holds the harness's [`WritePermit`] ([`Self::write_permit`]), which keeps
    /// every clock move and harness write out until the broadcasts have settled. Once the node
    /// exits, or the harness retires it or finishes, the runtime's every request is refused.
    /// This is the in-process form of the runtime's `[runtime] mode = "local-fork"` (DD-35); the
    /// runtime configuration gains that mode in task 19.2.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError`] if registry loading, runtime config, or broadcaster creation
    /// fails.
    pub fn build_runtime(
        &self,
        workspace_root: &Path,
        journal_path: &Path,
    ) -> Result<HpmRuntime, ForkProofError> {
        let registry = Arc::new(ContractRegistry::load_from_dir(
            &workspace_root.join("contracts"),
        )?);
        let base_currency = AssetId::native(self.chain);
        let mut config = RuntimeConfig::strict_defaults(base_currency)?;
        config.mandate = build_authorised_proof_mandate(self.chain)?;
        config.lowering_policy.erc20_return_policy =
            SafeErc20ReturnPolicy::RecordManifestForPostVerification;

        let journal = ExecutionJournal::open(journal_path)?;
        let broadcaster = Arc::new(Broadcaster::with_clock(
            self.build_erpc_client()?,
            journal,
            self.chain_time.broadcast_clock(),
        )?);
        let fork_erpc = Arc::new(self.build_erpc_client()?);

        Ok(HpmRuntime::new(config, registry)
            .with_erpc(self.erpc())
            .with_fork_erpc(fork_erpc)
            .with_broadcaster(broadcaster))
    }

    /// Fetches the pinned Base `L1Block` predeploy (`0x4200...0015`) fee storage slots at `header`
    /// (`R2-m1`).
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError`] if `self.chain != Chain::Base` or any pinned `eth_getStorageAt`
    /// call fails.
    #[expect(
        clippy::too_many_lines,
        reason = "unpacks all four pinned Base L1Block predeploy storage slots with checked byte slicing"
    )]
    pub async fn fetch_pinned_base_l1_block_info(
        &self,
        header: &SnapshotHeader,
        target_block_number: u64,
    ) -> Result<BaseL1BlockInfo, ForkProofError> {
        if self.chain != Chain::Base {
            return Err(ForkProofError::AssertionFailed {
                detail: format!(
                    "fetch_pinned_base_l1_block_info called on non-Base chain {:?}",
                    self.chain
                ),
            });
        }
        let (l1_base_fee_res, ecotone_scalars_res, blob_base_fee_res, operator_res) = tokio::join!(
            self.erpc.get_storage_at_pinned(
                header,
                BASE_L1_BLOCK_PREDEPLOY,
                BaseL1BlockInfo::L1_BASE_FEE_SLOT,
            ),
            self.erpc.get_storage_at_pinned(
                header,
                BASE_L1_BLOCK_PREDEPLOY,
                BaseL1BlockInfo::ECOTONE_L1_FEE_SCALARS_SLOT,
            ),
            self.erpc.get_storage_at_pinned(
                header,
                BASE_L1_BLOCK_PREDEPLOY,
                BaseL1BlockInfo::ECOTONE_L1_BLOB_BASE_FEE_SLOT,
            ),
            self.erpc.get_storage_at_pinned(
                header,
                BASE_L1_BLOCK_PREDEPLOY,
                BaseL1BlockInfo::OPERATOR_FEE_SCALARS_SLOT,
            ),
        );
        let l1_base_fee_word = l1_base_fee_res?;
        let ecotone_scalars_word = ecotone_scalars_res?;
        let blob_base_fee_word = blob_base_fee_res?;
        let operator_word = operator_res?;

        let scalars_bytes = ecotone_scalars_word.as_slice();
        let base_fee_scalar_slice = scalars_bytes
            .get(
                BaseL1BlockInfo::BASE_FEE_SCALAR_OFFSET
                    ..BaseL1BlockInfo::BASE_FEE_SCALAR_OFFSET.saturating_add(4),
            )
            .ok_or_else(|| ForkProofError::AssertionFailed {
                detail: String::from("invalid Ecotone base fee scalar byte range"),
            })?;
        let blob_fee_scalar_slice = scalars_bytes
            .get(
                BaseL1BlockInfo::BLOB_BASE_FEE_SCALAR_OFFSET
                    ..BaseL1BlockInfo::BLOB_BASE_FEE_SCALAR_OFFSET.saturating_add(4),
            )
            .ok_or_else(|| ForkProofError::AssertionFailed {
                detail: String::from("invalid Ecotone blob fee scalar byte range"),
            })?;
        let combined_scalars = scalars_bytes
            .get(
                BaseL1BlockInfo::BASE_FEE_SCALAR_OFFSET
                    ..BaseL1BlockInfo::BLOB_BASE_FEE_SCALAR_OFFSET.saturating_add(4),
            )
            .ok_or_else(|| ForkProofError::AssertionFailed {
                detail: String::from("invalid combined Ecotone scalar byte range"),
            })?;
        let op_bytes = operator_word.as_slice();
        let op_scalar_slice = op_bytes
            .get(
                BaseL1BlockInfo::OPERATOR_FEE_SCALAR_OFFSET
                    ..BaseL1BlockInfo::OPERATOR_FEE_SCALAR_OFFSET.saturating_add(4),
            )
            .ok_or_else(|| ForkProofError::AssertionFailed {
                detail: String::from("invalid Isthmus operator fee scalar byte range"),
            })?;
        let op_const_slice = op_bytes
            .get(
                BaseL1BlockInfo::OPERATOR_FEE_CONSTANT_OFFSET
                    ..BaseL1BlockInfo::OPERATOR_FEE_CONSTANT_OFFSET.saturating_add(8),
            )
            .ok_or_else(|| ForkProofError::AssertionFailed {
                detail: String::from("invalid Isthmus operator fee constant byte range"),
            })?;
        let da_scalar_bytes = [
            *op_bytes
                .get(BaseL1BlockInfo::DA_FOOTPRINT_GAS_SCALAR_OFFSET)
                .ok_or_else(|| ForkProofError::AssertionFailed {
                    detail: String::from("invalid Jovian DA footprint scalar byte 0"),
                })?,
            *op_bytes
                .get(BaseL1BlockInfo::DA_FOOTPRINT_GAS_SCALAR_OFFSET.saturating_add(1))
                .ok_or_else(|| ForkProofError::AssertionFailed {
                    detail: String::from("invalid Jovian DA footprint scalar byte 1"),
                })?,
        ];

        let l1_base_fee_scalar = U256::from_be_slice(base_fee_scalar_slice);
        let l1_blob_base_fee_scalar = U256::from_be_slice(blob_fee_scalar_slice);
        let empty_ecotone_scalars =
            l1_blob_base_fee_scalar.is_zero() && combined_scalars == BaseL1BlockInfo::EMPTY_SCALARS;
        let l1_fee_overhead = if empty_ecotone_scalars {
            let overhead_word = self
                .erpc
                .get_storage_at_pinned(
                    header,
                    BASE_L1_BLOCK_PREDEPLOY,
                    BaseL1BlockInfo::L1_OVERHEAD_SLOT,
                )
                .await?;
            Some(U256::from_be_bytes(overhead_word.0))
        } else {
            None
        };

        Ok(BaseL1BlockInfo {
            l2_block: Some(target_block_number),
            l1_base_fee: U256::from_be_bytes(l1_base_fee_word.0),
            l1_fee_overhead,
            l1_base_fee_scalar,
            l1_blob_base_fee: Some(U256::from_be_bytes(blob_base_fee_word.0)),
            l1_blob_base_fee_scalar: Some(l1_blob_base_fee_scalar),
            operator_fee_scalar: Some(U256::from_be_slice(op_scalar_slice)),
            operator_fee_constant: Some(U256::from_be_slice(op_const_slice)),
            da_footprint_gas_scalar: Some(u16::from_be_bytes(da_scalar_bytes)),
            empty_ecotone_scalars,
        })
    }

    /// Verifies exact 0-wei native ETH parity between revm 43 and live Anvil (`SIM-002`, `R2-m1`).
    ///
    /// On Ethereum Mainnet, asserts `anvil_post_eth == revm_post_eth` directly. On Base Mainnet,
    /// verifies that REVM `LoadFromPredeploy` charged the exact pinned `L1Block` predeploy Fjord
    /// L1 DA fee + Jovian operator fee for the pre-sign placeholder envelope (0-wei match), then
    /// adjusts by the exact deterministic `FastLZ` difference between `hpm-sim`'s placeholder
    /// signature and the exact journaled signed `raw_eip2718` bytes before asserting exact 0-wei
    /// parity against `anvil_post_eth`.
    ///
    /// # Errors
    ///
    /// Returns [`ForkProofError`] if any predeploy fetch, journal lookup, fee computation, or
    /// 0-wei parity invariant fails.
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "verifies exact 0-wei REVM-to-Anvil parity across pinned header, simulation output, journaled bytes, and mined receipt"
    )]
    pub async fn verify_exact_eth_parity_for_signed_tx(
        &self,
        runtime: &HpmRuntime,
        pre_header: SnapshotHeader,
        block_mode: SimulationBlockMode,
        sim_out: &hpm_runtime::LowerAndSimulateOutput,
        revm_post_eth: U256,
        anvil_post_eth: U256,
        anvil_gas_used: u64,
    ) -> Result<U256, ForkProofError> {
        if self.chain != Chain::Base {
            if anvil_post_eth != revm_post_eth {
                return Err(ForkProofError::AssertionFailed {
                    detail: format!(
                        "native ETH 0-wei parity mismatch: anvil={anvil_post_eth}, revm={revm_post_eth}"
                    ),
                });
            }
            return Ok(revm_post_eth);
        }

        let base_ctx = BaseSimContext::from_header(
            pre_header,
            block_mode,
            Address::ZERO,
            BaseL1FeeConfig::LoadFromPredeploy,
        )
        .map_err(|e| ForkProofError::AssertionFailed {
            detail: format!("failed constructing BaseSimContext: {e}"),
        })?;
        let l1_info = self
            .fetch_pinned_base_l1_block_info(&pre_header, base_ctx.block_number)
            .await?;
        let bundle = &sim_out.sealed.bundle;
        let tx = bundle
            .transactions
            .first()
            .ok_or_else(|| ForkProofError::AssertionFailed {
                detail: String::from("sealed bundle missing transaction 0"),
            })?;
        let placeholder_env = encode_placeholder_eip1559_envelope(EnvelopeFeeInput {
            chain_id: Chain::Base.chain_id().0,
            nonce: tx.nonce,
            gas_limit: bundle.gas_limit,
            max_fee_per_gas: bundle.max_fee_per_gas,
            max_priority_fee_per_gas: bundle.max_priority_fee_per_gas,
            to: tx.to,
            value: tx.value,
            input: AlloyBytes::copy_from_slice(tx.data.as_ref()),
        });
        let revm_gas = sim_out.simulation.report.gas_breakdown.tx_gas_used;
        let (expected_placeholder_l1_fee, expected_op_fee) =
            base_ctx.compute_l1_and_operator_fees(&l1_info, &placeholder_env, revm_gas);
        let sim_l1_fee =
            U256::from_str_radix(&sim_out.simulation.report.gas_breakdown.l1_data_fee_wei, 10)
                .map_err(|_| ForkProofError::AssertionFailed {
                    detail: String::from("malformed REVM l1_data_fee_wei"),
                })?;
        let sim_op_fee = U256::from_str_radix(
            &sim_out.simulation.report.gas_breakdown.operator_fee_wei,
            10,
        )
        .map_err(|_| ForkProofError::AssertionFailed {
            detail: String::from("malformed REVM operator_fee_wei"),
        })?;
        if sim_l1_fee != expected_placeholder_l1_fee {
            return Err(ForkProofError::AssertionFailed {
                detail: format!(
                    "Base REVM LoadFromPredeploy L1 DA fee mismatch: revm={sim_l1_fee}, predeploy_expected={expected_placeholder_l1_fee}"
                ),
            });
        }
        if sim_op_fee != expected_op_fee {
            return Err(ForkProofError::AssertionFailed {
                detail: format!(
                    "Base REVM LoadFromPredeploy operator fee mismatch: revm={sim_op_fee}, predeploy_expected={expected_op_fee}"
                ),
            });
        }

        let broadcaster = runtime
            .broadcaster()
            .ok_or_else(|| ForkProofError::AssertionFailed {
                detail: String::from("HpmRuntime missing broadcaster for signed-tx parity check"),
            })?;
        let entry = broadcaster
            .journal()
            .load_entry(sim_out.sealed.execution_id, 0)?
            .ok_or_else(|| ForkProofError::AssertionFailed {
                detail: String::from("missing journal entry for broadcasted Base tx"),
            })?;
        if entry.raw_eip2718.is_empty() {
            return Err(ForkProofError::AssertionFailed {
                detail: String::from("journal entry missing persisted raw_eip2718 bytes"),
            });
        }
        let (signed_l1_fee, signed_op_fee) =
            base_ctx.compute_l1_and_operator_fees(&l1_info, &entry.raw_eip2718, anvil_gas_used);
        if signed_op_fee != sim_op_fee {
            return Err(ForkProofError::AssertionFailed {
                detail: format!(
                    "Base operator fee mismatch: revm={sim_op_fee}, signed={signed_op_fee}"
                ),
            });
        }
        let sig_fastlz_delta = sim_l1_fee.abs_diff(signed_l1_fee);
        let max_sig_delta = sim_l1_fee
            .checked_div(U256::from(20u64))
            .unwrap_or(U256::ZERO);
        if sig_fastlz_delta > max_sig_delta {
            return Err(ForkProofError::AssertionFailed {
                detail: format!(
                    "unexpected divergence between placeholder L1 fee ({sim_l1_fee}) and signed L1 fee ({signed_l1_fee})"
                ),
            });
        }

        let expected_anvil_post_eth = revm_post_eth
            .checked_add(sim_l1_fee)
            .and_then(|v| v.checked_sub(signed_l1_fee))
            .ok_or_else(|| ForkProofError::AssertionFailed {
                detail: String::from("Base ETH parity arithmetic overflow/underflow"),
            })?;
        if anvil_post_eth != expected_anvil_post_eth {
            return Err(ForkProofError::AssertionFailed {
                detail: format!(
                    "Base native ETH 0-wei parity mismatch: anvil={anvil_post_eth}, expected={expected_anvil_post_eth} (revm={revm_post_eth}, sim_l1={sim_l1_fee}, signed_l1={signed_l1_fee})"
                ),
            });
        }
        Ok(expected_anvil_post_eth)
    }

    /// Waits until the node the harness started is ready, it exits, or `timeout` passes.
    ///
    /// No RPC is sent until the child itself reports `Listening on 127.0.0.1:<port>` on its own
    /// standard output. anvil prints that line only after it bound the listener (a fork after
    /// loading its upstream block), and a bound port cannot be bound again, so from then on the
    /// reserved port is the child's: another process's node on that port is never taken for it.
    /// A child that reports any other address is refused. The process is checked again after the
    /// first header, and a child that failed to bind because the port was taken is a lost port
    /// race.
    async fn wait_until_ready(
        &self,
        port: u16,
        timeout: Duration,
    ) -> Result<Readiness, ForkProofError> {
        let start = Instant::now();
        let reserved = format!("127.0.0.1:{port}");
        let mut ready_backoff = PollBackoff::new(1, READY_POLL_CAP_MS);
        loop {
            // Register Notify waiter BEFORE checking exit_status/listening_on so no wakeup
            // from drain_stdout can be lost between the check and await.
            let notified = self.node.listening_notify().notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(status) = self.node.exit_status()? {
                return self.exited_early(status);
            }
            if let Some(addresses) = self.node.listening_on() {
                if addresses == reserved {
                    // The child's own listener: every request goes only to it from now on.
                    self.link.witness_listener()?;
                    break;
                }
                return Err(ForkProofError::AnvilProcess {
                    detail: format!(
                        "anvil pid {} reports `Listening on {addresses}`, not the reserved {reserved}",
                        self.node.pid()
                    ),
                });
            }
            let Some(remaining) = timeout.checked_sub(start.elapsed()) else {
                return Err(ForkProofError::Timeout {
                    detail: format!(
                        "ephemeral anvil pid {} did not report listening on {reserved} within {timeout:?}",
                        self.node.pid()
                    ),
                });
            };
            tokio::select! {
                biased;
                () = notified => {}
                () = tokio::time::sleep(ready_backoff.next_delay(remaining)) => {}
            }
        }
        let mut head_backoff = PollBackoff::new(1, READY_POLL_CAP_MS);
        loop {
            let Some(remaining) = timeout.checked_sub(start.elapsed()) else {
                if let Some(status) = self.node.exit_status()? {
                    return self.exited_early(status);
                }
                return Err(ForkProofError::Timeout {
                    detail: format!(
                        "ephemeral anvil pid {} on port {port} listens but did not serve a header within {timeout:?}",
                        self.node.pid()
                    ),
                });
            };
            if let Ok(Ok(head)) = tokio::time::timeout(
                remaining,
                self.erpc
                    .fetch_snapshot_header(self.chain, BlockNumberOrTag::Latest),
            )
            .await
            {
                if let Some(status) = self.node.exit_status()? {
                    return self.exited_early(status);
                }
                self.chain_time.observe_head(head.timestamp);
                return Ok(Readiness::Ready);
            }
            if let Some(status) = self.node.exit_status()? {
                return self.exited_early(status);
            }
            let Some(sleep_rem) = timeout.checked_sub(start.elapsed()) else {
                return Err(ForkProofError::Timeout {
                    detail: format!(
                        "ephemeral anvil pid {} on port {port} listens but did not serve a header within {timeout:?}",
                        self.node.pid()
                    ),
                });
            };
            tokio::time::sleep(head_backoff.next_delay(sleep_rem)).await;
        }
    }

    fn exited_early(&self, status: ExitStatus) -> Result<Readiness, ForkProofError> {
        let stderr = self.node.stderr_tail();
        if lost_port_race(&stderr) {
            Ok(Readiness::LostPortRace)
        } else {
            Err(ForkProofError::AnvilProcess {
                detail: format!(
                    "anvil exited with {status} before serving JSON-RPC: {}",
                    stderr.trim()
                ),
            })
        }
    }

    /// A pinned fork must serve its pinned block as head (design §11.1).
    async fn check_fork_pin(&self, source: &ForkSource) -> Result<(), ForkProofError> {
        match source.pinned_block() {
            Some(pin) => verify_fork_pin(pin, &self.latest_header().await?),
            None => Ok(()),
        }
    }
}

/// How a launch attempt ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Readiness {
    /// The node serves JSON-RPC.
    Ready,
    /// Another process bound the port first; retry on a new one.
    LostPortRace,
}

/// What an `eth_call` at the latest block did ([`EphemeralAnvilHarness::call`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "an EVM call either returns or reverts"
)]
pub enum CallOutcome {
    /// The call returned these bytes.
    Returned(AlloyBytes),
    /// The call reverted with this data (selector and arguments; empty for a bare `revert()`).
    Reverted(AlloyBytes),
}

impl CallOutcome {
    /// Whether the call reverted with a custom error whose selector is `selector`.
    #[must_use]
    pub fn reverted_with(&self, selector: [u8; 4]) -> bool {
        matches!(self, Self::Reverted(data) if data.starts_with(&selector))
    }
}

/// The revert data of a failed `eth_call` whose error has JSON-RPC `code` and carries `data`
/// as revert data (alloy's `as_revert_data`), or `None` when the node failed for another
/// reason: code 3 is an execution revert (empty data for a bare `revert()`), and any other
/// error is one only when it carries revert data.
fn revert_data(code: i64, data: Option<AlloyBytes>) -> Option<AlloyBytes> {
    data.or_else(|| (code == 3).then(AlloyBytes::new))
}

/// The one field of an `eth_getTransactionByHash` result the harness reads.
#[derive(Debug, serde::Deserialize)]
struct MinedInput {
    input: AlloyBytes,
}

/// What a `callTracer` frame did, as far as native value goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum FrameKind {
    /// A `CALL`: moves its value to its callee.
    Call,
    /// A `SELFDESTRUCT`: moves the contract's balance to its beneficiary.
    Selfdestruct,
    /// Every other frame: a `DELEGATECALL` reports its parent's value without moving it, and a
    /// static call or a create sends nothing to an existing account.
    #[serde(other)]
    Other,
}

/// One frame of a `callTracer` trace: only the fields that move native value.
#[derive(Debug, serde::Deserialize)]
struct CallFrame {
    #[serde(rename = "type")]
    kind: FrameKind,
    /// The frame's callee (absent for a failed create).
    to: Option<Address>,
    /// Native value of the frame (absent when zero).
    value: Option<U256>,
    /// Why the frame reverted; its whole subtree was rolled back.
    #[serde(default)]
    error: Option<String>,
    /// Frames this one called.
    #[serde(default)]
    calls: Vec<Self>,
}

impl CallFrame {
    /// Native wei this frame and its subframes sent to `account`. Only a `CALL` or a
    /// `SELFDESTRUCT` that did not revert moves value. `None` on overflow.
    fn value_sent_to(&self, account: Address) -> Option<U256> {
        if self.error.is_some() {
            return Some(U256::ZERO);
        }
        let moves_value = matches!(self.kind, FrameKind::Call | FrameKind::Selfdestruct);
        let own = if moves_value && self.to == Some(account) {
            self.value.unwrap_or(U256::ZERO)
        } else {
            U256::ZERO
        };
        self.calls.iter().try_fold(own, |sum, frame| {
            sum.checked_add(frame.value_sent_to(account)?)
        })
    }
}

/// Native wei the subcalls of transaction trace `trace` sent to `account`: the top-level frame is
/// the sender's own call and is not counted, and a reverted transaction moved nothing. `None` on
/// overflow.
fn inflow_from_subcalls(trace: &CallFrame, account: Address) -> Option<U256> {
    if trace.error.is_some() {
        return Some(U256::ZERO);
    }
    trace.calls.iter().try_fold(U256::ZERO, |sum, frame| {
        sum.checked_add(frame.value_sent_to(account)?)
    })
}

/// Maximum JSON container nesting depth handled on the zero-allocation streaming `callTracer`
/// fast path before falling back to [`crate::link::decode`].
///
/// Kept strictly below `serde_json`'s default 128-container recursion limit so every payload
/// accepted by the fast path is guaranteed to be accepted by `serde_json` too, while anything at
/// or beyond the limit falls back for bit-exact `recursion limit exceeded` diagnostics.
const MAX_FAST_JSON_DEPTH: usize = 124;

/// Maximum `CallFrame` stack depth representable within [`MAX_FAST_JSON_DEPTH`] (root envelope
/// `{` + `result: {` = 2 containers, plus 2 containers per nested `calls: [{ ... }]`).
const MAX_FAST_FRAME_DEPTH: usize = 64;

/// Outcome of the zero-allocation streaming `callTracer` fast path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FastTraceScan {
    /// Strictly validated non-error reply whose native inflow fits in `U256`.
    Inflow(U256),
    /// Strictly validated non-error reply whose non-reverted native inflow overflows `U256`.
    Overflow,
    /// Reply requires the `serde_json` fallback (JSON-RPC error, malformed syntax, exotic escape,
    /// non-ASCII bytes, duplicate known key, or deep nesting).
    Fallback,
}

/// Whether the frame being scanned is the top-level transaction frame (whose own value is not
/// counted as inflow) or a nested subcall frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FrameScope {
    Root,
    Subcall,
}

/// Decodes a raw `debug_traceTransaction` (`callTracer`) JSON-RPC reply into native inflow to
/// `account`.
///
/// Uses a zero-allocation 8-byte SWAR streaming scanner on canonical JSON-RPC replies to avoid
/// materializing intermediate `serde_json::Value` DOMs and `CallFrame` trees (especially large
/// calldata/returndata `input`/`output` hex strings), and falls back strictly to
/// [`decode`] + [`inflow_from_subcalls`] on any JSON-RPC error, non-ASCII text,
/// exotic escape, deep nesting, or malformed syntax so every error and edge case matches
/// bit-for-bit.
fn decode_native_inflow_reply(body: &[u8], account: Address) -> Result<Option<U256>, LinkError> {
    match scan_rpc_call_tracer_inflow(body, account) {
        FastTraceScan::Inflow(total) => Ok(Some(total)),
        FastTraceScan::Overflow => Ok(None),
        FastTraceScan::Fallback => {
            let trace: CallFrame = decode(NodeMethod::DebugTraceTransaction, body)?;
            Ok(inflow_from_subcalls(&trace, account))
        }
    }
}

/// Zero-allocation streaming scanner over a JSON-RPC `debug_traceTransaction` (`callTracer`)
/// response body.
fn scan_rpc_call_tracer_inflow(body: &[u8], account: Address) -> FastTraceScan {
    const BIT_RESULT: u8 = 1;
    const BIT_ERROR: u8 = 2;

    let mut scanner = TraceScanner::new(body);
    scanner.skip_ws();
    if scanner.consume_byte(b'{').is_none() {
        return FastTraceScan::Fallback;
    }
    scanner.skip_ws();
    if scanner.consume_byte(b'}').is_some() {
        return FastTraceScan::Fallback;
    }

    let account_bytes: &[u8; 20] = account.as_ref();
    let mut seen: u8 = 0;
    let mut result_scan = FastTraceScan::Fallback;

    loop {
        let Some(key) = scanner.scan_plain_ascii_string() else {
            return FastTraceScan::Fallback;
        };
        scanner.skip_ws();
        if scanner.consume_byte(b':').is_none() {
            return FastTraceScan::Fallback;
        }
        scanner.skip_ws();
        match key {
            b"result" => {
                if seen & BIT_RESULT != 0 {
                    return FastTraceScan::Fallback;
                }
                seen |= BIT_RESULT;
                result_scan = scanner.scan_call_frame_iterative(account_bytes);
                if result_scan == FastTraceScan::Fallback {
                    return FastTraceScan::Fallback;
                }
            }
            b"error" => {
                if seen & BIT_ERROR != 0 {
                    return FastTraceScan::Fallback;
                }
                seen |= BIT_ERROR;
                let Some(after_null) = scanner.rest.strip_prefix(b"null") else {
                    return FastTraceScan::Fallback;
                };
                scanner.rest = after_null;
            }
            _ => {
                // Root `{` already consumes 1 container level.
                if scanner
                    .skip_json_value(MAX_FAST_JSON_DEPTH.saturating_sub(1))
                    .is_none()
                {
                    return FastTraceScan::Fallback;
                }
            }
        }
        scanner.skip_ws();
        if scanner.consume_byte(b',').is_some() {
            scanner.skip_ws();
            continue;
        }
        if scanner.consume_byte(b'}').is_none() {
            return FastTraceScan::Fallback;
        }
        break;
    }

    scanner.skip_ws();
    if !scanner.rest.is_empty() || (seen & BIT_RESULT == 0) {
        return FastTraceScan::Fallback;
    }
    result_scan
}

/// Zero-allocation slice-advancing RFC 8259 JSON scanner for `callTracer` replies.
struct TraceScanner<'a> {
    rest: &'a [u8],
}

impl<'a> TraceScanner<'a> {
    const fn new(rest: &'a [u8]) -> Self {
        Self { rest }
    }

    #[inline]
    const fn skip_ws(&mut self) {
        while let Some((&b, tail)) = self.rest.split_first() {
            if b > b' ' {
                break;
            }
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.rest = tail;
            } else {
                break;
            }
        }
    }

    #[inline]
    fn consume_byte(&mut self, expected: u8) -> Option<()> {
        let (&b, tail) = self.rest.split_first()?;
        if b == expected {
            self.rest = tail;
            Some(())
        } else {
            None
        }
    }

    /// Pure 64-bit SWAR mask with bit 7 set in every lane whose byte is `< 0x20`, `>= 0x80`,
    /// `b'"'`, or `b'\\'`. The lowest set bit (`mask.trailing_zeros() >> 3`) always identifies the
    /// exact first special byte in little-endian byte order.
    #[inline]
    const fn swar_string_special_mask(word: u64) -> u64 {
        const LO: u64 = 0x0101_0101_0101_0101;
        const HI: u64 = 0x8080_8080_8080_8080;
        const CTRL: u64 = 0x2020_2020_2020_2020;
        const QUOTE: u64 = 0x2222_2222_2222_2222;
        const SLASH: u64 = 0x5C5C_5C5C_5C5C_5C5C;

        let high_or_ctrl = (word | word.wrapping_sub(CTRL)) & HI;
        let xq = word ^ QUOTE;
        let has_quote = xq.wrapping_sub(LO) & !xq & HI;
        let xs = word ^ SLASH;
        let has_slash = xs.wrapping_sub(LO) & !xs & HI;
        high_or_ctrl | has_quote | has_slash
    }

    /// Locates the first byte in `bytes` that is `< 0x20`, `>= 0x80`, `b'"'`, or `b'\\'`,
    /// probing the first 8 bytes immediately (for short JSON keys) and then scanning 32 bytes per
    /// iteration via branchless 4x-unrolled 64-bit SWAR.
    #[inline]
    fn find_string_special(bytes: &[u8]) -> Option<usize> {
        #[inline]
        const fn is_special(b: u8) -> bool {
            b.cast_signed() < 0x20 || b == b'"' || b == b'\\'
        }

        // Fast 1-word SWAR probe for short JSON keys and short hex quantities (`<= 8` bytes).
        if let Some((first8, rest)) = bytes.split_first_chunk::<8>() {
            let m0 = Self::swar_string_special_mask(u64::from_le_bytes(*first8));
            if m0 != 0 {
                return usize::try_from(m0.trailing_zeros().wrapping_shr(3)).ok();
            }
            let mut offset = 8_usize;
            let (chunks32, rem32) = rest.as_chunks::<32>();
            for chunk in chunks32 {
                let (words, _) = chunk.as_chunks::<8>();
                let [w0, w1, w2, w3] = match words {
                    [a, b, c, d] => [
                        u64::from_le_bytes(*a),
                        u64::from_le_bytes(*b),
                        u64::from_le_bytes(*c),
                        u64::from_le_bytes(*d),
                    ],
                    _ => [0; 4],
                };
                let m0 = Self::swar_string_special_mask(w0);
                let m1 = Self::swar_string_special_mask(w1);
                let m2 = Self::swar_string_special_mask(w2);
                let m3 = Self::swar_string_special_mask(w3);
                if (m0 | m1 | m2 | m3) != 0 {
                    let (lane_off, mask) = if m0 != 0 {
                        (0_usize, m0)
                    } else if m1 != 0 {
                        (8_usize, m1)
                    } else if m2 != 0 {
                        (16_usize, m2)
                    } else {
                        (24_usize, m3)
                    };
                    let byte_off = usize::try_from(mask.trailing_zeros().wrapping_shr(3)).ok()?;
                    return offset.checked_add(lane_off)?.checked_add(byte_off);
                }
                offset = offset.wrapping_add(32);
            }
            let (chunks8, tail) = rem32.as_chunks::<8>();
            for chunk in chunks8 {
                let m = Self::swar_string_special_mask(u64::from_le_bytes(*chunk));
                if m != 0 {
                    let byte_off = usize::try_from(m.trailing_zeros().wrapping_shr(3)).ok()?;
                    return offset.checked_add(byte_off);
                }
                offset = offset.wrapping_add(8);
            }
            for (i, &b) in tail.iter().enumerate() {
                if is_special(b) {
                    return offset.checked_add(i);
                }
            }
            return None;
        }
        for (i, &b) in bytes.iter().enumerate() {
            if is_special(b) {
                return Some(i);
            }
        }
        None
    }

    /// Scans an unescaped printable-ASCII JSON string and returns its inner bytes.
    /// Any escape, control byte, or non-ASCII byte returns `None` to trigger fallback.
    #[inline]
    fn scan_plain_ascii_string(&mut self) -> Option<&'a [u8]> {
        self.consume_byte(b'"')?;
        let stop = Self::find_string_special(self.rest)?;
        let (content, after_content) = self.rest.split_at_checked(stop)?;
        let (&delim, tail) = after_content.split_first()?;
        if delim != b'"' {
            return None;
        }
        self.rest = tail;
        Some(content)
    }

    /// Skips a strict RFC 8259 JSON string, validating 2-byte escapes, BMP/surrogate-pair
    /// Unicode escapes, and multi-byte RFC 3629 UTF-8 sequences without heap allocation.
    /// Unpaired surrogates, invalid escapes, raw control bytes, or invalid UTF-8 bail to fallback.
    #[inline]
    fn skip_json_string(&mut self) -> Option<()> {
        self.consume_byte(b'"')?;
        loop {
            let stop = Self::find_string_special(self.rest)?;
            let after_content = self.rest.get(stop..)?;
            let (&delim, tail) = after_content.split_first()?;
            if delim == b'"' {
                self.rest = tail;
                return Some(());
            }
            if delim == b'\\' {
                let (&escaped, after_escape) = tail.split_first()?;
                if matches!(
                    escaped,
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't'
                ) {
                    self.rest = after_escape;
                    continue;
                }
                if escaped == b'u' {
                    let (hex4, after_u) = after_escape.split_first_chunk::<4>()?;
                    let code = parse_hex_u16(*hex4)?;
                    if !(0xD800..=0xDFFF).contains(&code) {
                        self.rest = after_u;
                        continue;
                    }
                    if (0xD800..=0xDBFF).contains(&code) {
                        let (&[bs, u_ch, h0, h1, h2, h3], after_pair) =
                            after_u.split_first_chunk::<6>()?;
                        if bs == b'\\' && u_ch == b'u' {
                            let low = parse_hex_u16([h0, h1, h2, h3])?;
                            if (0xDC00..=0xDFFF).contains(&low) {
                                self.rest = after_pair;
                                continue;
                            }
                        }
                    }
                }
                return None;
            }
            if delim >= 0x80 {
                let seq_len = match delim {
                    0xC2..=0xDF => 2,
                    0xE0..=0xEF => 3,
                    0xF0..=0xF4 => 4,
                    _ => return None,
                };
                let (seq, after_seq) = after_content.split_at_checked(seq_len)?;
                if std::str::from_utf8(seq).is_err() {
                    return None;
                }
                self.rest = after_seq;
                continue;
            }
            return None;
        }
    }

    /// Validates and skips a strict RFC 8259 JSON number.
    fn skip_json_number(&mut self) -> Option<()> {
        if let Some((&b'-', tail)) = self.rest.split_first() {
            self.rest = tail;
        }
        let (&first, tail) = self.rest.split_first()?;
        match first {
            b'0' => {
                self.rest = tail;
            }
            b'1'..=b'9' => {
                self.rest = tail;
                while let Some((&b, next)) = self.rest.split_first() {
                    if b.is_ascii_digit() {
                        self.rest = next;
                    } else {
                        break;
                    }
                }
            }
            _ => return None,
        }
        if let Some((&b'.', after_dot)) = self.rest.split_first() {
            let (&d, mut tail) = after_dot.split_first()?;
            if !d.is_ascii_digit() {
                return None;
            }
            while let Some((&b, next)) = tail.split_first() {
                if b.is_ascii_digit() {
                    tail = next;
                } else {
                    break;
                }
            }
            self.rest = tail;
        }
        if let Some((&(b'e' | b'E'), mut after_exp)) = self.rest.split_first() {
            if let Some((&(b'+' | b'-'), after_sign)) = after_exp.split_first() {
                after_exp = after_sign;
            }
            let (&d, mut tail) = after_exp.split_first()?;
            if !d.is_ascii_digit() {
                return None;
            }
            while let Some((&b, next)) = tail.split_first() {
                if b.is_ascii_digit() {
                    tail = next;
                } else {
                    break;
                }
            }
            self.rest = tail;
        }
        Some(())
    }

    /// Validates and skips any RFC 8259 JSON value up to `max_depth` container levels without
    /// recursion or heap allocation.
    #[inline]
    fn skip_json_value(&mut self, max_depth: usize) -> Option<()> {
        self.skip_ws();
        let &first = self.rest.first()?;
        match first {
            b'"' => self.skip_json_string(),
            b't' => {
                self.rest = self.rest.strip_prefix(b"true")?;
                Some(())
            }
            b'f' => {
                self.rest = self.rest.strip_prefix(b"false")?;
                Some(())
            }
            b'n' => {
                self.rest = self.rest.strip_prefix(b"null")?;
                Some(())
            }
            b'-' | b'0'..=b'9' => self.skip_json_number(),
            b'{' | b'[' => self.skip_json_container(max_depth),
            _ => None,
        }
    }

    /// Iteratively validates and skips a nested JSON object or array up to `max_depth` levels.
    #[inline(never)]
    fn skip_json_container(&mut self, max_depth: usize) -> Option<()> {
        const KIND_OBJECT: u8 = 0;
        const KIND_ARRAY: u8 = 1;

        let depth_cap = max_depth.min(MAX_FAST_JSON_DEPTH);
        let mut stack = [KIND_OBJECT; MAX_FAST_JSON_DEPTH];
        let mut top = 0_usize;

        loop {
            self.skip_ws();
            let &first = self.rest.first()?;
            match first {
                b'"' => self.skip_json_string()?,
                b't' => {
                    self.rest = self.rest.strip_prefix(b"true")?;
                }
                b'f' => {
                    self.rest = self.rest.strip_prefix(b"false")?;
                }
                b'n' => {
                    self.rest = self.rest.strip_prefix(b"null")?;
                }
                b'-' | b'0'..=b'9' => self.skip_json_number()?,
                b'{' => {
                    if top >= depth_cap {
                        return None;
                    }
                    self.consume_byte(b'{')?;
                    self.skip_ws();
                    if self.consume_byte(b'}').is_none() {
                        if let Some(slot) = stack.get_mut(top) {
                            *slot = KIND_OBJECT;
                        }
                        top = top.saturating_add(1);
                        self.skip_json_string()?;
                        self.skip_ws();
                        self.consume_byte(b':')?;
                        continue;
                    }
                }
                b'[' => {
                    if top >= depth_cap {
                        return None;
                    }
                    self.consume_byte(b'[')?;
                    self.skip_ws();
                    if self.consume_byte(b']').is_none() {
                        if let Some(slot) = stack.get_mut(top) {
                            *slot = KIND_ARRAY;
                        }
                        top = top.saturating_add(1);
                        continue;
                    }
                }
                _ => return None,
            }

            loop {
                if top == 0 {
                    return Some(());
                }
                self.skip_ws();
                let kind = stack
                    .get(top.saturating_sub(1))
                    .copied()
                    .unwrap_or(KIND_OBJECT);
                if kind == KIND_OBJECT {
                    if self.consume_byte(b',').is_some() {
                        self.skip_ws();
                        self.skip_json_string()?;
                        self.skip_ws();
                        self.consume_byte(b':')?;
                        break;
                    }
                    self.consume_byte(b'}')?;
                } else {
                    if self.consume_byte(b',').is_some() {
                        break;
                    }
                    self.consume_byte(b']')?;
                }
                top = top.saturating_sub(1);
            }
        }
    }

    /// Parses one non-`calls` key/value field inside a `CallFrame` object into `acc`.
    #[inline]
    fn scan_call_frame_scalar_field(
        &mut self,
        key: &[u8],
        account: &[u8; 20],
        remaining_json_depth: usize,
        acc: &mut FrameAccum,
    ) -> Option<()> {
        const BIT_TYPE: u8 = 1;
        const BIT_TO: u8 = 2;
        const BIT_VALUE: u8 = 4;
        const BIT_ERROR: u8 = 8;

        match key {
            b"type" => {
                if acc.seen & BIT_TYPE != 0 {
                    return None;
                }
                acc.seen |= BIT_TYPE;
                let s = self.scan_plain_ascii_string()?;
                acc.kind = match s {
                    b"CALL" => FrameKind::Call,
                    b"SELFDESTRUCT" => FrameKind::Selfdestruct,
                    _ => FrameKind::Other,
                };
            }
            b"to" => {
                if acc.seen & BIT_TO != 0 {
                    return None;
                }
                acc.seen |= BIT_TO;
                if let Some(after_null) = self.rest.strip_prefix(b"null") {
                    self.rest = after_null;
                } else {
                    let s = self.scan_plain_ascii_string()?;
                    acc.to_matches = parse_hex_address_eq(s, account)?;
                }
            }
            b"value" => {
                if acc.seen & BIT_VALUE != 0 {
                    return None;
                }
                acc.seen |= BIT_VALUE;
                if let Some(after_null) = self.rest.strip_prefix(b"null") {
                    self.rest = after_null;
                } else {
                    let s = self.scan_plain_ascii_string()?;
                    acc.value = parse_hex_u256(s)?;
                }
            }
            b"error" => {
                if acc.seen & BIT_ERROR != 0 {
                    return None;
                }
                acc.seen |= BIT_ERROR;
                if let Some(after_null) = self.rest.strip_prefix(b"null") {
                    self.rest = after_null;
                } else {
                    self.skip_json_string()?;
                    acc.has_error = true;
                }
            }
            _ => {
                self.skip_json_value(remaining_json_depth)?;
            }
        }
        Some(())
    }

    /// Consumes a non-empty JSON object opening `{` (rejecting empty `{}` since `CallFrame`
    /// requires a `"type"` field).
    #[inline]
    fn enter_nonempty_frame_object(&mut self) -> Option<()> {
        self.skip_ws();
        self.consume_byte(b'{')?;
        self.skip_ws();
        if self.consume_byte(b'}').is_some() {
            return None;
        }
        Some(())
    }

    /// Iteratively scans a root `CallFrame` object and all nested `calls` arrays using a fixed
    /// stack-resident frame buffer with zero recursion and zero heap allocations.
    fn scan_call_frame_iterative(&mut self, account: &[u8; 20]) -> FastTraceScan {
        const BIT_CALLS: u8 = 16;

        if self.enter_nonempty_frame_object().is_none() {
            return FastTraceScan::Fallback;
        }

        let mut stack = [FrameAccum::new(); MAX_FAST_FRAME_DEPTH];
        let mut top = 0_usize;

        loop {
            let Some(key) = self.scan_plain_ascii_string() else {
                return FastTraceScan::Fallback;
            };
            self.skip_ws();
            if self.consume_byte(b':').is_none() {
                return FastTraceScan::Fallback;
            }
            self.skip_ws();

            if key == b"calls" {
                let Some(cur) = stack.get_mut(top) else {
                    return FastTraceScan::Fallback;
                };
                if cur.seen & BIT_CALLS != 0 || self.consume_byte(b'[').is_none() {
                    return FastTraceScan::Fallback;
                }
                cur.seen |= BIT_CALLS;
                self.skip_ws();
                if self.consume_byte(b']').is_none() {
                    let next_top = top.saturating_add(1);
                    let child_json_depth = 2_usize.saturating_add(next_top.saturating_mul(2));
                    if next_top >= MAX_FAST_FRAME_DEPTH
                        || child_json_depth > MAX_FAST_JSON_DEPTH
                        || self.enter_nonempty_frame_object().is_none()
                    {
                        return FastTraceScan::Fallback;
                    }
                    top = next_top;
                    if let Some(slot) = stack.get_mut(top) {
                        *slot = FrameAccum::new();
                    }
                    continue;
                }
            } else {
                let cur_json_depth = 2_usize.saturating_add(top.saturating_mul(2));
                let rem_depth = MAX_FAST_JSON_DEPTH.saturating_sub(cur_json_depth);
                let Some(cur) = stack.get_mut(top) else {
                    return FastTraceScan::Fallback;
                };
                if self
                    .scan_call_frame_scalar_field(key, account, rem_depth, cur)
                    .is_none()
                {
                    return FastTraceScan::Fallback;
                }
            }

            loop {
                self.skip_ws();
                if self.consume_byte(b',').is_some() {
                    self.skip_ws();
                    break;
                }
                if self.consume_byte(b'}').is_none() {
                    return FastTraceScan::Fallback;
                }
                let scope = if top == 0 {
                    FrameScope::Root
                } else {
                    FrameScope::Subcall
                };
                let Some(&finished) = stack.get(top) else {
                    return FastTraceScan::Fallback;
                };
                let outcome = finished.finish(scope);
                if outcome == FastTraceScan::Fallback || top == 0 {
                    return outcome;
                }
                top = top.saturating_sub(1);
                if let Some(parent) = stack.get_mut(top) {
                    parent.fold_child(outcome);
                }
                self.skip_ws();
                if self.consume_byte(b',').is_some() {
                    if self.enter_nonempty_frame_object().is_none() {
                        return FastTraceScan::Fallback;
                    }
                    top = top.saturating_add(1);
                    if let Some(slot) = stack.get_mut(top) {
                        *slot = FrameAccum::new();
                    }
                    break;
                }
                if self.consume_byte(b']').is_none() {
                    return FastTraceScan::Fallback;
                }
            }
        }
    }
}

/// Stack-resident accumulator for one `CallFrame` while streaming its JSON fields.
#[derive(Clone, Copy)]
struct FrameAccum {
    seen: u8,
    kind: FrameKind,
    to_matches: bool,
    value: U256,
    has_error: bool,
    subcalls_sum: Option<U256>,
}

impl FrameAccum {
    const fn new() -> Self {
        Self {
            seen: 0,
            kind: FrameKind::Other,
            to_matches: false,
            value: U256::ZERO,
            has_error: false,
            subcalls_sum: Some(U256::ZERO),
        }
    }

    #[inline]
    fn fold_child(&mut self, outcome: FastTraceScan) {
        match outcome {
            FastTraceScan::Inflow(v) => {
                self.subcalls_sum = self.subcalls_sum.and_then(|acc| acc.checked_add(v));
            }
            FastTraceScan::Overflow => {
                self.subcalls_sum = None;
            }
            FastTraceScan::Fallback => {}
        }
    }

    fn finish(self, scope: FrameScope) -> FastTraceScan {
        if self.seen & 1 == 0 {
            return FastTraceScan::Fallback;
        }
        if self.has_error {
            return FastTraceScan::Inflow(U256::ZERO);
        }
        let total = match scope {
            FrameScope::Root => self.subcalls_sum,
            FrameScope::Subcall => {
                let own = if matches!(self.kind, FrameKind::Call | FrameKind::Selfdestruct)
                    && self.to_matches
                {
                    self.value
                } else {
                    U256::ZERO
                };
                self.subcalls_sum.and_then(|sub| own.checked_add(sub))
            }
        };
        total.map_or(FastTraceScan::Overflow, FastTraceScan::Inflow)
    }
}

#[inline]
const fn parse_hex_nibble(b: u8) -> Option<u8> {
    let digit = b.wrapping_sub(b'0');
    if digit <= 9 {
        return Some(digit);
    }
    let alpha = (b | 0x20).wrapping_sub(b'a');
    if alpha <= 5 {
        return Some(alpha.wrapping_add(10));
    }
    None
}

#[inline]
fn parse_hex_u16(hex: [u8; 4]) -> Option<u16> {
    let n0 = u16::from(parse_hex_nibble(hex[0])?);
    let n1 = u16::from(parse_hex_nibble(hex[1])?);
    let n2 = u16::from(parse_hex_nibble(hex[2])?);
    let n3 = u16::from(parse_hex_nibble(hex[3])?);
    Some(n0.wrapping_shl(12) | n1.wrapping_shl(8) | n2.wrapping_shl(4) | n3)
}

/// Validates a canonical `"0x"` + 40 ASCII hex digit address string and checks equality against
/// `account` in a single allocation-free pass.
fn parse_hex_address_eq(s: &[u8], account: &[u8; 20]) -> Option<bool> {
    let hex = s.strip_prefix(b"0x")?;
    let (pairs, rem) = hex.as_chunks::<2>();
    if pairs.len() != 20 || !rem.is_empty() {
        return None;
    }
    let mut matches = true;
    for (&[hi_b, lo_b], &expected) in pairs.iter().zip(account.iter()) {
        let hi = parse_hex_nibble(hi_b)?;
        let lo = parse_hex_nibble(lo_b)?;
        if (hi.wrapping_shl(4) | lo) != expected {
            matches = false;
        }
    }
    Some(matches)
}

/// Parses a canonical `"0x"` + `1..=64` ASCII hex digit quantity string into `U256`.
/// Non-canonical spellings (leading zeros on multi-digit values, decimal strings, empty `"0x"`,
/// `> 64` digits) return `None` to fall back to `serde_json`.
fn parse_hex_u256(s: &[u8]) -> Option<U256> {
    let hex = s.strip_prefix(b"0x")?;
    if hex.is_empty() || hex.len() > 64 {
        return None;
    }
    if hex.len() > 1 && matches!(hex.first(), Some(b'0')) {
        return None;
    }
    if hex.len() <= 16 {
        let mut lo = 0_u64;
        for &b in hex {
            lo = lo.wrapping_shl(4) | u64::from(parse_hex_nibble(b)?);
        }
        return Some(U256::from(lo));
    }
    let mut l0 = 0_u64;
    let mut l1 = 0_u64;
    let mut l2 = 0_u64;
    let mut l3 = 0_u64;
    for &b in hex {
        let nibble = u64::from(parse_hex_nibble(b)?);
        let c0 = l0.wrapping_shr(60);
        let c1 = l1.wrapping_shr(60);
        let c2 = l2.wrapping_shr(60);
        l0 = l0.wrapping_shl(4) | nibble;
        l1 = l1.wrapping_shl(4) | c0;
        l2 = l2.wrapping_shl(4) | c1;
        l3 = l3.wrapping_shl(4) | c2;
    }
    Some(U256::from_limbs([l0, l1, l2, l3]))
}

fn verify_fork_pin(pin: PinnedForkBlock, head: &SnapshotHeader) -> Result<(), ForkProofError> {
    let found = PinnedForkBlock::new(head.block_number, head.block_hash);
    if found == pin {
        Ok(())
    } else {
        Err(ForkProofError::ForkPin {
            expected: pin,
            found,
        })
    }
}

#[cfg(test)]
fn loopback_url(port: u16) -> Result<Url, ForkProofError> {
    let url = format!("http://127.0.0.1:{port}");
    Url::parse(&url).map_err(|e| ForkProofError::AnvilProcess {
        detail: format!("invalid loopback anvil url {url}: {e}"),
    })
}

fn loopback_erpc_client(chain: Chain, rpc_url: &Url) -> Result<ErpcClient, ForkProofError> {
    let mut endpoints = BTreeMap::new();
    endpoints.insert(
        chain,
        Url::parse(rpc_url.as_str()).map_err(|e| ForkProofError::AnvilProcess {
            detail: format!("invalid loopback anvil url {rpc_url}: {e}"),
        })?,
    );
    let cfg = ErpcConfig::from_endpoints(
        endpoints,
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::AllowLocalForkPath,
    )?;
    Ok(ErpcClient::new(cfg)?)
}

/// Builds a deterministic authorized [`RiskMandate`] for real-EOA fork proofs.
///
/// # Errors
///
/// Returns [`ForkProofError::Domain`] if parameter bounds fail validation.
pub fn build_authorised_proof_mandate(chain: Chain) -> Result<RiskMandate, ForkProofError> {
    let mut chains = BTreeSet::new();
    chains.insert(chain);
    let mut protocols = BTreeSet::new();
    protocols.insert(ProtocolId::Weth);
    protocols.insert(ProtocolId::UniswapV3);
    protocols.insert(ProtocolId::AerodromeSlipstream);
    let health = HealthBand::new(18_000, 2_000, 13_000, BorrowAuthority::Forbidden)?;
    Ok(RiskMandate {
        name: String::from("hpm-fork-proof-mandate"),
        chains,
        protocols,
        max_slippage_bps: Bps::new(100)?,
        max_drain_bps: Bps::new(150)?,
        health,
        mode: MandateMode::Authorised,
        raw_calldata: RawCalldataPolicy::Disallowed,
        metamorphic: MetamorphicPolicy::RejectSelfDestruct,
    })
}

/// Builds a zero-L1-fee [`BaseL1FeeConfig`] matching local non-OP-Stack `anvil --chain-id 8453`
/// gas accounting for exact 0-wei ETH parity while running genuine `BaseEvm` / Beryl rules.
#[must_use]
pub fn zero_l1_fee_base_config(block_number: u64) -> BaseL1FeeConfig {
    BaseL1FeeConfig::zero(block_number)
}

/// Resolves the workspace root directory from `CARGO_MANIFEST_DIR`.
#[must_use]
pub fn workspace_root_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Executes a real signed fresh-EOA WETH9 wrap + `HpmPostConditionGuard` verification proof on a
/// live Mainnet or Base RPC fork (`--fork-url`, zero impersonation or state cheats).
///
/// Steps:
/// 1. Spawns ephemeral `anvil --fork-url <fork_url> --chain-id <chain_id>` (NO impersonation flags).
/// 2. Funds a freshly generated local EOA via a real signed EIP-1559 ETH transfer from genesis #0.
/// 3. Ensures the pinned `HpmPostConditionGuard` at its CREATE2 address ([`ensure_guard`]): the
///    chain's own deployment when the fork has one, else a signed deployment through the
///    deterministic deployment proxy from a fresh funded key.
/// 4. Lowers & simulates a `Multicall3.aggregate3Value` bundle wrapping `wrap_amount_wei` into
///    canonical WETH9 + transferring WETH9 to the fresh EOA + asserting terminal
///    `HpmPostConditionGuard.assertPostConditions` in local revm 43 over live `ErpcForkDb`.
/// 5. Broadcasts strictly through `HpmRuntime::execute_approved` (`hpm-exec::Broadcaster`) and
///    verifies receipt `status == 1` and exact 0-wei WETH balance parity on the live fork!
///
/// # Errors
///
/// Returns [`ForkProofError`] if Anvil fork startup, RPC calls, simulation, broadcast, or parity
/// checks fail.
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end live fork proof sequentially orchestrating spawn, deploy, lower, REVM sim, broadcast, and parity check"
)]
pub async fn run_live_rpc_fork_proof(
    chain: Chain,
    fork_url: String,
    wrap_amount_wei: U256,
) -> Result<LiveForkProofReport, ForkProofError> {
    let weth_address = match chain {
        Chain::EthereumMainnet => CANONICAL_MAINNET_WETH9,
        Chain::Base => CANONICAL_BASE_WETH9,
        other => {
            return Err(ForkProofError::AssertionFailed {
                detail: format!("live fork proof only supports Mainnet/Base, got {other}"),
            });
        }
    };

    let harness =
        EphemeralAnvilHarness::spawn(AnvilLaunchConfig::live_fork(chain, fork_url)).await?;
    let ws_root = workspace_root_dir();
    let tmp = TempDir::new().map_err(|e| ForkProofError::AnvilProcess {
        detail: format!("failed creating temp journal dir: {e}"),
    })?;
    let runtime = harness.build_runtime(&ws_root, &tmp.path().join("live_fork_exec.redb"))?;

    // Fund a freshly generated EOA via real signed EIP-1559 ETH transfer (ZERO impersonation!).
    let funding_wei = wrap_amount_wei
        .checked_add(U256::from(1_000_000_000_000_000_000u128))
        .ok_or_else(|| ForkProofError::AssertionFailed {
            detail: String::from("funding amount overflow"),
        })?;
    let user_signer = harness.create_funded_eoa(funding_wei).await?;
    let user_eoa = user_signer.address();

    // The pinned guard at its CREATE2 address: found on the fork once deployed on the chain (owner
    // action O3), deployed on the fork from a fresh funded key until then.
    let guard = ensure_guard(&harness, runtime.registry()).await?;
    let (guard_address, guard_codehash) = (guard.address, guard.codehash);

    let pre_header = harness.latest_header().await?;
    let erpc = harness.erpc();
    let (pre_native_balance_res, pre_weth_balance_res, weth_code_res, mc3_code_res, user_nonce_res) = tokio::join!(
        erpc.get_balance_pinned(&pre_header, user_eoa),
        harness.query_erc20_balance(&pre_header, weth_address, user_eoa),
        erpc.get_code_pinned_uncached(&pre_header, weth_address),
        erpc.get_code_pinned_uncached(&pre_header, CANONICAL_MULTICALL3),
        erpc.get_transaction_count_pinned(&pre_header, user_eoa),
    );
    let pre_native_balance = pre_native_balance_res?;
    let pre_weth_balance = pre_weth_balance_res?;
    let weth_code = weth_code_res?;
    let mc3_code = mc3_code_res?;
    let weth_codehash = keccak256(weth_code.as_ref());
    let mc3_codehash = keccak256(mc3_code.as_ref());
    let user_nonce = user_nonce_res?;

    let gas_price = pre_header
        .base_fee_per_gas
        .saturating_mul(2)
        .max(2_000_000_000);
    let expires_at = pre_header.timestamp.saturating_add(600);

    let guard_bundle = PostConditionBundle {
        deadline: U256::from(expires_at),
        codeChecks: vec![
            CodehashCheck {
                target: weth_address,
                expectedHash: weth_codehash,
            },
            CodehashCheck {
                target: guard_address,
                expectedHash: guard_codehash,
            },
        ],
        balanceFloors: vec![BalanceFloorCheck {
            token: weth_address,
            account: user_eoa,
            minPostBal: wrap_amount_wei,
        }],
        ..PostConditionBundle::default()
    };

    let mut verified_codehashes = BTreeMap::new();
    verified_codehashes.insert(CANONICAL_MULTICALL3, mc3_codehash);
    verified_codehashes.insert(weth_address, weth_codehash);
    verified_codehashes.insert(guard_address, guard_codehash);

    let lowering_req = LoweringRequest {
        bundle_id: 1,
        program_id: hpm_domain::ProgramId(B256::repeat_byte(0xF1)),
        wave: 0,
        required_boundaries: Vec::new(),
        chain,
        target: ExecutionTarget::Multicall3,
        sender: user_eoa,
        executor: CANONICAL_MULTICALL3,
        target_address: CANONICAL_MULTICALL3,
        native_value: wrap_amount_wei,
        nonce: user_nonce,
        max_fee_per_gas: gas_price,
        max_priority_fee_per_gas: gas_price,
        gas_limit: 500_000,
        block_ref: pre_header.to_block_ref(),
        verified_codehashes,
        verified_impl_codehashes: BTreeMap::new(),
        sealed_code_pins: vec![
            SealedCodePin {
                address: CANONICAL_MULTICALL3,
                expected_runtime_codehash: mc3_codehash,
                invoked_selectors: Vec::new(),
                proxy: SealedProxyExpectation::None,
            },
            SealedCodePin {
                address: weth_address,
                expected_runtime_codehash: weth_codehash,
                invoked_selectors: vec![deposit_0Call::SELECTOR, transferCall::SELECTOR],
                proxy: SealedProxyExpectation::None,
            },
            SealedCodePin {
                address: guard_address,
                expected_runtime_codehash: guard_codehash,
                invoked_selectors: Vec::new(),
                proxy: SealedProxyExpectation::None,
            },
        ],
        mandate_hash: runtime.config().mandate.canonical_hash(),
        expires_at_unix_secs: expires_at,
        atomicity: AtomicityRequirement::AtomicSingleTx,
        calls: vec![
            LoweringCall {
                target: weth_address,
                selector: Some(deposit_0Call::SELECTOR),
                raw_calldata_override: None,
                call_kind: CallKind::CallWithValue,
                native_value: wrap_amount_wei,
                args: Vec::new(),
                return_mode: ReturnCaptureMode::Discard,
                caller_context: CallerContextRequirement::ContextAgnostic,
                failure_mode: CallFailureMode::MustSucceed,
            },
            LoweringCall {
                target: weth_address,
                selector: Some(transferCall::SELECTOR),
                raw_calldata_override: None,
                call_kind: CallKind::Call,
                native_value: U256::ZERO,
                args: vec![
                    hpm_lowering::CallArg::pinned_address(
                        user_eoa,
                        hpm_lowering::CallArgRole::Recipient,
                    ),
                    hpm_lowering::CallArg::u256(
                        wrap_amount_wei,
                        hpm_lowering::CallArgRole::BoundedAmount,
                        hpm_lowering::ArgMutability::Pinned,
                    ),
                ],
                return_mode: ReturnCaptureMode::Discard,
                caller_context: CallerContextRequirement::ContextAgnostic,
                failure_mode: CallFailureMode::MustSucceed,
            },
        ],
        post_condition_guard: Some(build_post_condition_guard_spec(
            guard_address,
            &guard_bundle,
        )),
        makina: None,
    };

    let base_currency = AssetId::native(chain);
    let mut asset_prices = BTreeMap::new();
    asset_prices.insert(base_currency, AssetBasePrice::one());
    asset_prices.insert(AssetId::erc20(chain, weth_address), AssetBasePrice::one());

    let mut allowed_recipients = BTreeSet::new();
    allowed_recipients.insert(weth_address);
    allowed_recipients.insert(user_eoa);

    let fork_db = runtime.build_live_fork_db(pre_header)?;
    // Load live L1Block predeploy slots directly from the forked chain (including real Base Fjord
    // L1 DA + Jovian operator fees on live Base forks — NEVER zeroed!).
    let l1_cfg = BaseL1FeeConfig::LoadFromPredeploy;

    let sim_out = runtime.lower_and_simulate(LowerAndSimulateRequest {
        lowering_request: &lowering_req,
        lowering_policy: None,
        backend: fork_db,
        sim_context: SimulationContextInput {
            plan_id: hpm_domain::PlanId(B256::repeat_byte(0xF2)),
            header: pre_header,
            block_mode: SimulationBlockMode::HypotheticalChildBlock {
                next_block_number: pre_header.block_number.saturating_add(1),
                next_timestamp: pre_header.timestamp.saturating_add(1),
                next_base_fee: None,
            },
            beneficiary: Address::ZERO,
            prevrandao: pre_header
                .prevrandao
                .filter(|p| !p.is_zero())
                .unwrap_or_else(|| B256::repeat_byte(0x42)),
            base_l1_fee_config: l1_cfg,
            mandate: build_authorised_proof_mandate(chain)?,
            base_currency: Some(base_currency),
            postcondition_enforcement: Some(PostConditionEnforcement::MandatoryForStateChanging),
            registry_enforcement: Some(RegistryEnforcement::RequireManifestForCertification),
            contract_checks: Vec::new(),
            tracked_balances: vec![TrackedBalanceQuery {
                account: user_eoa,
                token: weth_address,
            }],
            tracked_allowances: Vec::new(),
            allowed_spenders: BTreeSet::new(),
            allowed_recipients,
            managed_accounts: BTreeSet::new(),
            void_return_erc20_allowlist: BTreeSet::new(),
            expected_safe_module: None,
            asset_prices,
            realizable_unwind_override_base: None,
            health_readings: Vec::new(),
            health_probes: Vec::new(),
            expected_outputs: Vec::new(),
            max_call_frames: None,
        },
        accounting: None,
        plan_output: None,
        expected_approval_digest: None,
        now_unix_secs: pre_header.timestamp.saturating_add(2),
    })?;

    let cert = sim_out
        .simulation
        .report
        .certificate
        .as_ref()
        .ok_or_else(|| ForkProofError::AssertionFailed {
            detail: format!(
                "live fork REVM simulation did not certify bundle: alerts={:?} revert={:?}",
                sim_out.simulation.report.risk_alerts, sim_out.simulation.report.revert_reason
            ),
        })?;

    // The runtime broadcasts only under the harness's write permit, released once it settled.
    let permit = harness.write_permit().await?;
    let broadcast = runtime
        .execute_approved(ExecuteApprovedRequest {
            bundle: &sim_out.sealed.bundle,
            certificate: Some(cert),
            simulation: Some(&sim_out.simulation),
            grant: ApprovalGrant {
                execution_id: sim_out.sealed.execution_id,
                expected_approval_digest: sim_out.simulation.report.approval_digest,
                now_unix_secs: pre_header.timestamp.saturating_add(2),
                mode: ExecutionMode::LiveBroadcast,
            },
            signing: ExecutionSigningInput::Signer(&user_signer),
        })
        .await?;

    let tx_hash = broadcast
        .transactions
        .first()
        .ok_or_else(|| ForkProofError::AssertionFailed {
            detail: String::from("broadcast receipt missing transaction"),
        })?
        .tx_hash;
    let receipt = harness
        .wait_for_receipt(tx_hash, Duration::from_secs(20))
        .await?;
    permit.release().await?;
    if !receipt.status() {
        return Err(ForkProofError::AssertionFailed {
            detail: format!("live fork guarded WETH9 wrap tx {tx_hash} reverted"),
        });
    }

    let recon = runtime
        .reconcile_execution(
            sim_out.sealed.execution_id,
            0,
            pre_header.timestamp.saturating_add(5),
        )
        .await?;
    let confirmed_block_number = match recon {
        ReconciliationOutcome::Confirmed {
            block_number,
            evm_succeeded: true,
            ..
        } => block_number,
        other => {
            return Err(ForkProofError::AssertionFailed {
                detail: format!("unexpected live fork reconciliation outcome: {other:?}"),
            });
        }
    };

    let post_header = harness.latest_header().await?;
    let anvil_post_eth = harness
        .erpc()
        .get_balance_pinned(&post_header, user_eoa)
        .await?;
    let post_weth = harness
        .query_erc20_balance(&post_header, weth_address, user_eoa)
        .await?;
    let revm_native_post =
        apply_revm_token_delta(&sim_out, pre_native_balance, user_eoa, base_currency)?;
    let revm_weth_post = apply_revm_token_delta(
        &sim_out,
        pre_weth_balance,
        user_eoa,
        AssetId::erc20(chain, weth_address),
    )?;
    let revm_gas_used = sim_out.simulation.report.gas_breakdown.tx_gas_used;
    if revm_gas_used != receipt.gas_used {
        return Err(ForkProofError::AssertionFailed {
            detail: format!(
                "live fork gas parity mismatch: revm={revm_gas_used}, anvil={}",
                receipt.gas_used
            ),
        });
    }
    let revm_signed_native_post = harness
        .verify_exact_eth_parity_for_signed_tx(
            &runtime,
            pre_header,
            SimulationBlockMode::HypotheticalChildBlock {
                next_block_number: pre_header.block_number.saturating_add(1),
                next_timestamp: pre_header.timestamp.saturating_add(1),
                next_base_fee: None,
            },
            &sim_out,
            revm_native_post,
            anvil_post_eth,
            receipt.gas_used,
        )
        .await?;
    if post_weth != revm_weth_post || post_weth != wrap_amount_wei {
        return Err(ForkProofError::AssertionFailed {
            detail: format!(
                "live fork WETH9 0-wei parity mismatch: anvil={post_weth}, revm={revm_weth_post}, expected={wrap_amount_wei}"
            ),
        });
    }

    // Every answer above came from the node this proof started.
    harness.finish().await?;
    Ok(LiveForkProofReport {
        chain,
        pre_block_number: pre_header.block_number,
        fresh_eoa: user_eoa,
        guard_address,
        weth_address,
        wrap_tx_hash: tx_hash,
        confirmed_block_number,
        revm_post_eth: revm_signed_native_post,
        anvil_post_eth,
        revm_post_weth: revm_weth_post,
        post_weth_balance: post_weth,
        revm_gas_used,
        anvil_gas_used: receipt.gas_used,
    })
}

fn apply_revm_token_delta(
    sim_out: &hpm_runtime::LowerAndSimulateOutput,
    pre_balance: U256,
    account: Address,
    asset: AssetId,
) -> Result<U256, ForkProofError> {
    let delta = sim_out
        .simulation
        .report
        .token_deltas
        .iter()
        .find(|d| d.account == account && d.asset == asset)
        .ok_or_else(|| ForkProofError::AssertionFailed {
            detail: format!("REVM report missing token_delta for ({account}, {asset})"),
        })?;
    let raw = delta.delta_raw_signed.as_str();
    if let Some(neg) = raw.strip_prefix('-') {
        let mag = U256::from_str_radix(neg, 10).map_err(|e| ForkProofError::AssertionFailed {
            detail: format!("invalid negative REVM delta {raw}: {e}"),
        })?;
        pre_balance
            .checked_sub(mag)
            .ok_or_else(|| ForkProofError::AssertionFailed {
                detail: format!("REVM delta {raw} underflows pre_balance {pre_balance}"),
            })
    } else {
        let pos = raw.strip_prefix('+').unwrap_or(raw);
        let mag = U256::from_str_radix(pos, 10).map_err(|e| ForkProofError::AssertionFailed {
            detail: format!("invalid positive REVM delta {raw}: {e}"),
        })?;
        pre_balance
            .checked_add(mag)
            .ok_or_else(|| ForkProofError::AssertionFailed {
                detail: format!("REVM delta {raw} overflows pre_balance {pre_balance}"),
            })
    }
}

fn reserve_loopback_port() -> Result<u16, ForkProofError> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| ForkProofError::AnvilProcess {
        detail: format!("failed binding ephemeral loopback port: {e}"),
    })?;
    let port = listener
        .local_addr()
        .map_err(|e| ForkProofError::AnvilProcess {
            detail: format!("failed reading ephemeral port: {e}"),
        })?
        .port();
    drop(listener);
    Ok(port)
}

#[cfg(test)]
mod tests {
    use alloy_primitives::B256;
    use alloy_rpc_client::RpcClient;
    use hpm_domain::Chain;
    use hpm_rpc::build_strict_erpc_http_client;

    use super::*;
    use crate::accounts::{ANVIL_DEV_ACCOUNTS, AccountRefusal};
    use crate::node::{AnvilNode, BaseUpgradeName, LaunchRefusal};
    use crate::writes::WriteRefusal;

    fn header(number: u64, hash: B256) -> SnapshotHeader {
        SnapshotHeader {
            chain: Chain::Base,
            block_number: number,
            block_hash: hash,
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: crate::pins::BASE_DENIM_PIN_TIMESTAMP,
            base_fee_per_gas: 1,
            excess_blob_gas: None,
            prevrandao: None,
        }
    }

    /// A `callTracer` trace of a fee claim paying native ETH: the rewards manager unwraps WETH
    /// (WETH9 sends it the ETH) and forwards it to the holder; a delegate call reports value it
    /// does not move; a frame that reverted after paying the holder, and its subcalls, moved
    /// nothing.
    const CLAIM_TRACE: &str = r#"{
        "type": "CALL", "from": "0x1111111111111111111111111111111111111111",
        "to": "0x2222222222222222222222222222222222222222", "value": "0x0",
        "calls": [
            { "type": "CALL", "from": "0x2222222222222222222222222222222222222222",
              "to": "0x3333333333333333333333333333333333333333",
              "calls": [
                { "type": "CALL", "from": "0x4200000000000000000000000000000000000006",
                  "to": "0x3333333333333333333333333333333333333333", "value": "0x6b5404cb2c" },
                { "type": "CALL", "from": "0x3333333333333333333333333333333333333333",
                  "to": "0x1111111111111111111111111111111111111111", "value": "0x6b5404cb2c" },
                { "type": "DELEGATECALL", "from": "0x3333333333333333333333333333333333333333",
                  "to": "0x1111111111111111111111111111111111111111", "value": "0x10" },
                { "type": "STATICCALL", "from": "0x3333333333333333333333333333333333333333",
                  "to": "0x1111111111111111111111111111111111111111" },
                { "type": "CALL", "from": "0x3333333333333333333333333333333333333333",
                  "to": "0x1111111111111111111111111111111111111111", "value": "0x5",
                  "error": "execution reverted",
                  "calls": [
                    { "type": "CALL", "from": "0x1111111111111111111111111111111111111111",
                      "to": "0x1111111111111111111111111111111111111111", "value": "0x7" }
                  ] }
              ] },
            { "type": "SELFDESTRUCT", "from": "0x5555555555555555555555555555555555555555",
              "to": "0x1111111111111111111111111111111111111111", "value": "0x2" }
        ]
    }"#;

    #[test]
    fn native_inflow_counts_calls_and_selfdestructs_to_the_account() {
        let trace: CallFrame = serde_json::from_str(CLAIM_TRACE).unwrap();
        let holder = Address::repeat_byte(0x11);
        assert_eq!(
            inflow_from_subcalls(&trace, holder),
            Some(U256::from(0x6b_5404_cb2c_u64 + 2)),
            "the forwarded ETH and the self-destruct; never the delegate call's reported value, \
             the reverted frame's or its subcall's"
        );
        assert_eq!(
            trace.value_sent_to(Address::repeat_byte(0x33)),
            Some(U256::from(0x6b_5404_cb2c_u64)),
            "the manager received the unwrapped WETH"
        );
    }

    #[test]
    fn native_inflow_of_a_reverted_transaction_is_zero() {
        let reverted: CallFrame = serde_json::from_str(
            r#"{ "type": "CALL", "to": "0x2222222222222222222222222222222222222222",
                 "error": "execution reverted",
                 "calls": [ { "type": "CALL", "value": "0x9",
                              "to": "0x1111111111111111111111111111111111111111" } ] }"#,
        )
        .unwrap();
        assert_eq!(
            inflow_from_subcalls(&reverted, Address::repeat_byte(0x11)),
            Some(U256::ZERO)
        );
    }

    #[test]
    fn native_inflow_overflow_is_none() {
        let frame = |value: U256| CallFrame {
            kind: FrameKind::Call,
            to: Some(Address::repeat_byte(0x11)),
            value: Some(value),
            error: None,
            calls: Vec::new(),
        };
        let root = CallFrame {
            calls: vec![frame(U256::MAX), frame(U256::from(1_u8))],
            ..frame(U256::ZERO)
        };
        assert_eq!(
            inflow_from_subcalls(&root, Address::repeat_byte(0x11)),
            None
        );
    }

    #[test]
    fn swar_streaming_call_tracer_matches_serde_fast_path() {
        let holder = Address::repeat_byte(0x11);
        let holder_hex = "0x1111111111111111111111111111111111111111";
        let eip55_hex = "0xAbCdEf0123456789aBcDeF0123456789AbCdEf01";
        let eip55_addr: Address = eip55_hex.parse().unwrap();
        let wrap_ok =
            |result_json: &str| format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result_json}}}"#);

        // 1. Canonical CLAIM_TRACE (fast path MUST succeed and match serde_json bit-for-bit).
        let claim_body = wrap_ok(CLAIM_TRACE);
        assert_eq!(
            scan_rpc_call_tracer_inflow(claim_body.as_bytes(), holder),
            FastTraceScan::Inflow(U256::from(0x6b_5404_cb2c_u64 + 2))
        );
        assert_eq!(
            decode_native_inflow_reply(claim_body.as_bytes(), holder).unwrap(),
            Some(U256::from(0x6b_5404_cb2c_u64 + 2))
        );

        // 2. Field order permutations, reverted overflow subtree, escaped revertReason,
        //    null optional fields, duplicate unknown keys, mixed-case EIP-55 address,
        //    empty error string, full 256-bit value, and `"error": null` at envelope level.
        let fast_path_cases: Vec<(String, Address)> = vec![
            (
                wrap_ok(
                    r#"{
                        "calls": [
                            {
                                "calls": [
                                    {"value": "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "to": "0x1111111111111111111111111111111111111111", "type": "CALL"},
                                    {"value": "0x1", "to": "0x1111111111111111111111111111111111111111", "type": "CALL"}
                                ],
                                "error": "execution reverted",
                                "revertReason": "Error(\"quoted \\\\ slash \\n newline\")",
                                "type": "CALL"
                            },
                            {
                                "value": "0x2a",
                                "to": "0x1111111111111111111111111111111111111111",
                                "error": null,
                                "gas": "0x5208",
                                "gas": "0x5209",
                                "input": "0xdeadbeef00112233445566778899aabbccddeeff00112233445566778899aabb",
                                "type": "SELFDESTRUCT"
                            }
                        ],
                        "to": null,
                        "value": null,
                        "type": "CALL"
                    }"#,
                ),
                holder,
            ),
            (
                format!(
                    r#"{{"id":99,"error":null,"result":{{"type":"CALL","calls":[{{"type":"CALL","to":"{eip55_hex}","value":"0x100000000000000000000000000000000","calls":[]}},{{"type":"CALL","to":"{eip55_hex}","value":"0x5","error":""}}]}},"jsonrpc":"2.0"}}"#
                ),
                eip55_addr,
            ),
            (
                wrap_ok(&format!(
                    r#"{{"type":"CALL","calls":[{{"type":"CALL","to":"{holder_hex}","value":"0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}},{{"type":"CALL","to":"{holder_hex}","value":"0x1"}}]}}"#
                )),
                holder,
            ),
            (
                wrap_ok(&format!(
                    r#"{{"calls":[{{"type":"CALL","to":"{holder_hex}","value":"0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}},{{"type":"CALL","to":"{holder_hex}","value":"0x1"}}],"error":"out of gas","type":"CALL"}}"#
                )),
                holder,
            ),
            (
                wrap_ok(&format!(
                    r#"{{"type":"CALL","meta":[-0,12.34e+5,true,false,null,{{"nested":[1,2,3]}}],"calls":[{{"type":"CALL","to":"{holder_hex}","value":"0x0"}}]}}"#
                )),
                holder,
            ),
        ];

        for (body, acct) in &fast_path_cases {
            let ref_trace: CallFrame =
                decode(NodeMethod::DebugTraceTransaction, body.as_bytes()).unwrap();
            let expected = inflow_from_subcalls(&ref_trace, *acct);
            let expected_scan = expected.map_or(FastTraceScan::Overflow, FastTraceScan::Inflow);
            assert_eq!(
                scan_rpc_call_tracer_inflow(body.as_bytes(), *acct),
                expected_scan,
                "fast path should handle valid canonical reply: {body}"
            );
            assert_eq!(
                decode_native_inflow_reply(body.as_bytes(), *acct).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn swar_streaming_call_tracer_falls_back_identically_on_errors_and_exotics() {
        let holder = Address::repeat_byte(0x11);
        let holder_hex = "0x1111111111111111111111111111111111111111";
        let wrap_ok =
            |result_json: &str| format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result_json}}}"#);

        let mut deep_frame = format!(r#"{{"type":"CALL","to":"{holder_hex}","value":"0x3"}}"#);
        for _ in 0..64 {
            deep_frame = format!(r#"{{"type":"CALL","calls":[{deep_frame}]}}"#);
        }

        let fallback_cases: Vec<String> = vec![
            wrap_ok(&deep_frame),
            wrap_ok(&format!(
                r#"{{"type":"CALL","calls":[{{"type":"CALL","to":"{holder_hex}","value":"0x00"}}]}}"#
            )),
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"tracing disabled"}}"#
                .to_owned(),
            r#"{"jsonrpc":"2.0","id":1,"result":{"type":"CALL"},"error":{"code":-32000,"message":"late error"}}"#
                .to_owned(),
            wrap_ok(r#"{"to":"0x1111111111111111111111111111111111111111"}"#),
            wrap_ok(r#"{"type":"CALL","calls":null}"#),
            wrap_ok(r#"{"type":"STATICCALL","to":"0xzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"}"#),
            wrap_ok(r#"{"type":"CALL","type":"CALL"}"#),
            wrap_ok(r#"{"type":"CALL","bad_num":01}"#),
            format!("{} trailing", wrap_ok(r#"{"type":"CALL"}"#)),
            r#"{"jsonrpc":"2.0","id":1}"#.to_owned(),
        ];

        for body in &fallback_cases {
            assert_eq!(
                scan_rpc_call_tracer_inflow(body.as_bytes(), holder),
                FastTraceScan::Fallback,
                "expected fallback on: {body}"
            );
            let actual = decode_native_inflow_reply(body.as_bytes(), holder);
            let expected = decode::<CallFrame>(NodeMethod::DebugTraceTransaction, body.as_bytes())
                .map(|t| inflow_from_subcalls(&t, holder));
            assert_eq!(actual, expected, "parity mismatch on fallback case: {body}");
        }

        // Depth 52, valid BMP unicode escapes, and valid UTF-8 strings now stay on the fast path
        // while matching serde_json bit-for-bit.
        let mut fast_deep = format!(r#"{{"type":"CALL","to":"{holder_hex}","value":"0x3"}}"#);
        for _ in 0..52 {
            fast_deep = format!(r#"{{"type":"CALL","calls":[{fast_deep}]}}"#);
        }
        let fast_cases: Vec<(String, U256)> = vec![
            (wrap_ok(&fast_deep), U256::from(3_u64)),
            (
                wrap_ok(r#"{"type":"CALL","revertReason":"caf\u00e9","calls":[]}"#),
                U256::ZERO,
            ),
            (
                wrap_ok("{\"type\":\"CALL\",\"revertReason\":\"caf\u{00e9}\",\"calls\":[]}"),
                U256::ZERO,
            ),
        ];
        for (body, expected_inflow) in &fast_cases {
            assert_eq!(
                scan_rpc_call_tracer_inflow(body.as_bytes(), holder),
                FastTraceScan::Inflow(*expected_inflow),
                "expected fast path on: {body}"
            );
            let actual = decode_native_inflow_reply(body.as_bytes(), holder);
            let expected = decode::<CallFrame>(NodeMethod::DebugTraceTransaction, body.as_bytes())
                .map(|t| inflow_from_subcalls(&t, holder));
            assert_eq!(actual, expected, "parity mismatch on fast case: {body}");
        }
    }

    #[test]
    fn call_outcome_matches_the_revert_selector() {
        let cooldown = CallOutcome::Reverted(AlloyBytes::from(vec![0xaa, 0x9a, 0x98, 0xdf]));
        assert!(cooldown.reverted_with([0xaa, 0x9a, 0x98, 0xdf]));
        assert!(!cooldown.reverted_with([0xd8, 0xaf, 0x40, 0xc5]));
        assert!(
            !CallOutcome::Returned(AlloyBytes::from(vec![0xaa, 0x9a, 0x98, 0xdf]))
                .reverted_with([0xaa, 0x9a, 0x98, 0xdf])
        );
        assert!(!CallOutcome::Reverted(AlloyBytes::new()).reverted_with([0, 0, 0, 0]));
    }

    #[test]
    fn call_revert_needs_code_three_or_revert_data() {
        let data = AlloyBytes::from(vec![0xaa, 0x9a, 0x98, 0xdf]);
        assert_eq!(
            revert_data(3, Some(data.clone())),
            Some(data.clone()),
            "a revert with data"
        );
        assert_eq!(
            revert_data(3, None),
            Some(AlloyBytes::new()),
            "a bare revert()"
        );
        assert_eq!(
            revert_data(-32_000, Some(data.clone())),
            Some(data),
            "another code that carries revert data"
        );
        assert_eq!(
            revert_data(-32_000, None),
            None,
            "a node failure, even one whose message says \"revert\", is not a revert"
        );
    }

    #[test]
    fn spawn_fork_pin_accepts_the_pinned_head() {
        let pin = PinnedForkBlock::new(64_184_800, B256::repeat_byte(0xfb));
        assert!(verify_fork_pin(pin, &header(64_184_800, B256::repeat_byte(0xfb))).is_ok());
    }

    #[test]
    fn spawn_fork_pin_refuses_another_hash_or_number() {
        let pin = PinnedForkBlock::new(64_184_800, B256::repeat_byte(0xfb));
        for head in [
            header(64_184_800, B256::repeat_byte(0x01)),
            header(64_184_801, B256::repeat_byte(0xfb)),
        ] {
            let err = verify_fork_pin(pin, &head).unwrap_err();
            let served = PinnedForkBlock::new(head.block_number, head.block_hash);
            assert!(
                matches!(err, ForkProofError::ForkPin { expected, found } if expected == pin && found == served),
                "{err}"
            );
        }
    }

    #[tokio::test]
    async fn spawn_local_node_seeds_chain_time_from_genesis() {
        let cfg = AnvilLaunchConfig::local_mainnet();
        let timestamp = hpm_sim::MAINNET_BPO2_TIMESTAMP.saturating_add(3_600);
        assert!(
            matches!(cfg.source, ForkSource::Local { timestamp: genesis, .. } if genesis == timestamp),
            "{cfg:?}"
        );
        let harness = EphemeralAnvilHarness::spawn(cfg).await.unwrap();
        assert_eq!(harness.chain_time().now_unix_secs(), timestamp);
        assert_eq!(harness.latest_header().await.unwrap().timestamp, timestamp);

        harness.create_funded_eoa(U256::from(1_u8)).await.unwrap();
        let head = harness.latest_header().await.unwrap();
        assert!(head.timestamp > timestamp, "a mined block moves time");
        assert_eq!(
            harness.chain_time().now_unix_secs(),
            head.timestamp,
            "chain time follows every head the harness reads"
        );
    }

    /// Dev #0 funds and nothing else; no dev account is ever called (ADR-003, design §11.3).
    #[tokio::test]
    async fn spawn_harness_refuses_dev_accounts_as_submitter_deployer_and_recipient() {
        let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_base())
            .await
            .unwrap();
        let head = harness.latest_header().await.unwrap();
        let mut key = String::from(ANVIL_GENESIS_ACCOUNT0_KEY_HEX);
        let dev_zero = ExecutionSigner::LocalPrivateKey(
            LocalPrivateKeySigner::from_hex_zeroizing(&mut key).unwrap(),
        );
        let refused = |err: ForkProofError, role: ProofRole, index: u8| {
            matches!(
                err,
                ForkProofError::AccountRefused {
                    role: refused_role,
                    reason: AccountRefusal::DevAccount { index: refused_index },
                    ..
                } if refused_role == role && refused_index == index
            )
        };

        let fresh = Address::repeat_byte(0x11);
        let err = harness
            .send_signed_eip1559_tx(
                &dev_zero,
                TxKind::Call(fresh),
                U256::from(1_u8),
                AlloyBytes::new(),
                21_000,
            )
            .await
            .unwrap_err();
        assert!(
            refused(err, ProofRole::Submitter, 0),
            "dev #0 never submits"
        );
        let err = harness
            .deploy_contract_signed(&dev_zero, "Empty", AlloyBytes::new(), 100_000)
            .await
            .unwrap_err();
        assert!(refused(err, ProofRole::Deployer, 0), "dev #0 never deploys");

        let sender = harness
            .create_funded_eoa(U256::from(1_000_000_000_000_000_u64))
            .await
            .unwrap();
        let funded = harness.latest_header().await.unwrap();
        let activation_admin = ANVIL_DEV_ACCOUNTS.get(5).copied().unwrap();
        let err = harness
            .send_signed_eip1559_tx(
                &sender,
                TxKind::Call(activation_admin),
                U256::from(1_u8),
                AlloyBytes::new(),
                21_000,
            )
            .await
            .unwrap_err();
        assert!(
            refused(err, ProofRole::Recipient, 5),
            "dev #5 is never called"
        );

        assert_eq!(
            funded.block_number,
            head.block_number.saturating_add(1),
            "only the funding transfer was mined"
        );
        assert_eq!(
            harness.latest_header().await.unwrap().block_hash,
            funded.block_hash,
            "the refused transactions were never sent"
        );
    }

    /// Another process's stock anvil, already serving on a loopback port; stopped on drop.
    struct ForeignNode {
        child: std::process::Child,
        port: u16,
    }

    impl ForeignNode {
        async fn start() -> Self {
            Self::start_on(reserve_loopback_port().unwrap()).await
        }

        async fn start_on(port: u16) -> Self {
            let child = std::process::Command::new("anvil")
                .args([
                    "--host",
                    "127.0.0.1",
                    "--port",
                    &port.to_string(),
                    "--silent",
                ])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let node = Self { child, port };
            let started = Instant::now();
            while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
                assert!(
                    started.elapsed() < Duration::from_secs(15),
                    "the foreign node listens"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            node
        }
    }

    impl Drop for ForeignNode {
        fn drop(&mut self) {
            let _killed = self.child.kill();
            let _reaped = self.child.wait();
        }
    }

    /// The block number another client reads on `port`.
    async fn block_number_on(port: u16) -> u64 {
        let client = RpcClient::new_http_with_client(
            build_strict_erpc_http_client().unwrap(),
            loopback_url(port).unwrap(),
        );
        let number: alloy_primitives::U64 =
            client.request_noparams("eth_blockNumber").await.unwrap();
        number.to::<u64>()
    }

    /// Integrity review ISSUE 3 and races review R3: once the node the harness started has
    /// exited, another process may take its port. The harness then refuses that process's
    /// answers, sends it no write, and `finish` reports the exit.
    #[tokio::test]
    async fn spawn_harness_refuses_answers_once_its_node_exited() {
        let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_mainnet())
            .await
            .unwrap();
        let port = harness.node_port();
        assert!(crate::node::kill_utility(harness.node.pid(), "KILL").unwrap());
        let started = Instant::now();
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "the port is freed"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _foreign = ForeignNode::start_on(port).await;
        let foreign_head = block_number_on(port).await;
        let exited = |err: &ForkProofError| matches!(err, ForkProofError::AnvilProcess { detail } if detail.contains("exited"));

        let read = harness.latest_header().await;
        assert!(
            read.as_ref().is_err_and(exited),
            "the harness took another process's answer: {read:?}"
        );
        let clock = crate::clock::ChainClock::new(&harness).unwrap();
        assert!(clock.mine(1).await.as_ref().is_err_and(exited), "mine");
        assert!(
            harness
                .create_funded_eoa(U256::from(1_u8))
                .await
                .as_ref()
                .is_err_and(exited),
            "transaction"
        );
        assert_eq!(
            block_number_on(port).await,
            foreign_head,
            "no write reached the other process"
        );
        assert!(harness.finish().await.as_ref().is_err_and(exited), "finish");
    }

    /// Another process that took a port: a plain TCP listener that records every byte it is
    /// sent and answers each connection with a JSON-RPC error.
    struct FakeListener {
        received: Arc<parking_lot::Mutex<Vec<u8>>>,
        stop: Arc<std::sync::atomic::AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl FakeListener {
        /// Listens on `port`, or `None` when another process holds it.
        fn start_on(port: u16) -> Option<Self> {
            use std::io::{Read, Write};
            let listener = TcpListener::bind(("127.0.0.1", port)).ok()?;
            listener.set_nonblocking(true).unwrap();
            let received = Arc::new(parking_lot::Mutex::new(Vec::new()));
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let thread = {
                let (received, stop) = (Arc::clone(&received), Arc::clone(&stop));
                std::thread::spawn(move || {
                    while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                        let Ok((mut stream, _)) = listener.accept() else {
                            std::thread::sleep(Duration::from_millis(5));
                            continue;
                        };
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_millis(200)))
                            .unwrap();
                        let mut buf = [0_u8; 4_096];
                        while let Ok(read @ 1..) = stream.read(&mut buf) {
                            received.lock().extend_from_slice(buf.get(..read).unwrap());
                        }
                        let body =
                            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"fake"}}"#;
                        let _sent = write!(
                            stream,
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                    }
                })
            };
            Some(Self {
                received,
                stop,
                thread: Some(thread),
            })
        }

        fn received(&self) -> String {
            String::from_utf8_lossy(&self.received.lock()).into_owned()
        }
    }

    impl Drop for FakeListener {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(thread) = self.thread.take() {
                let _joined = thread.join();
            }
        }
    }

    /// Kills the harness's node and waits until its port is free.
    async fn kill_node(harness: &EphemeralAnvilHarness, port: u16) {
        assert!(crate::node::kill_utility(harness.node.pid(), "KILL").unwrap());
        let started = Instant::now();
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "the port is freed"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// P1-1: once the node the harness started has exited, nothing the harness handed out
    /// reaches another listener on its port, not even one request byte: reads and sends through
    /// handed-out clients fail, and so do the harness's own writes.
    #[tokio::test]
    async fn spawn_revokes_handed_out_clients_once_its_node_exited() {
        let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_mainnet())
            .await
            .unwrap();
        let handed_out = harness.build_erpc_client().unwrap();
        let raw = RpcClient::new_http_with_client(
            build_strict_erpc_http_client().unwrap(),
            harness.rpc_url().clone(),
        );
        handed_out
            .fetch_snapshot_header(Chain::EthereumMainnet, BlockNumberOrTag::Latest)
            .await
            .unwrap();
        let port = harness.node_port();
        kill_node(&harness, port).await;
        let Some(fake) = FakeListener::start_on(port) else {
            // Another process took the freed port first: the check below needs our listener.
            return;
        };

        let read = handed_out
            .fetch_snapshot_header(Chain::EthereumMainnet, BlockNumberOrTag::Latest)
            .await;
        let sent: Result<B256, _> = raw
            .request(
                "eth_sendRawTransaction",
                (AlloyBytes::from_static(&[0x02]),),
            )
            .await;
        let mined = crate::clock::ChainClock::new(&harness)
            .unwrap()
            .mine(1)
            .await;

        assert!(read.is_err(), "a handed-out read was answered: {read:?}");
        assert!(sent.is_err(), "a handed-out send was answered: {sent:?}");
        assert!(mined.is_err(), "the clock wrote: {mined:?}");
        assert_eq!(
            fake.received(),
            "",
            "a request reached another process on the node's port"
        );
    }

    /// P2-2: a client the harness handed out (a runtime's broadcaster) sends a transaction only
    /// while the scenario driver holds the harness's write permit.
    #[tokio::test]
    async fn spawn_handed_out_clients_send_only_under_the_write_permit() {
        let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_mainnet())
            .await
            .unwrap();
        let sender = harness
            .create_funded_eoa(U256::from(1_000_000_000_000_000_u64))
            .await
            .unwrap();
        let head = harness.latest_header().await.unwrap();
        let fee = head.base_fee_per_gas.saturating_mul(2).max(2_000_000_000);
        let tx = TxEip1559 {
            chain_id: Chain::EthereumMainnet.chain_id().0,
            nonce: 0,
            gas_limit: 21_000,
            max_fee_per_gas: fee,
            max_priority_fee_per_gas: fee,
            to: TxKind::Call(Address::repeat_byte(0x11)),
            value: U256::from(1_u8),
            access_list: AccessList::default(),
            input: AlloyBytes::new(),
        };
        let signed = sign_eoa_tx_to_raw_rlp(&sender, &tx).unwrap();
        let handed_out = RpcClient::new_http_with_client(
            build_strict_erpc_http_client().unwrap(),
            harness.rpc_url().clone(),
        );

        let sent: Result<B256, _> = handed_out
            .request(
                "eth_sendRawTransaction",
                (AlloyBytes::from(signed.raw_eip2718.clone()),),
            )
            .await;

        assert!(sent.is_err(), "sent without the write permit: {sent:?}");
        assert_eq!(
            harness.latest_header().await.unwrap().block_hash,
            head.block_hash,
            "nothing landed"
        );

        // Under the permit the same send lands; harness writes and clock moves are refused while
        // it is held, so they never interleave with the runtime's broadcasts.
        let permit = harness.write_permit().await.unwrap();
        let permit_held =
            |err: &ForkProofError| matches!(err, ForkProofError::Write(WriteRefusal::PermitHeld));
        assert!(
            harness
                .create_funded_eoa(U256::from(1_u8))
                .await
                .as_ref()
                .is_err_and(permit_held),
            "a harness write under the permit"
        );
        let clock = crate::clock::ChainClock::new(&harness).unwrap();
        assert!(
            clock.mine(1).await.as_ref().is_err_and(permit_held),
            "a clock move under the permit"
        );
        assert!(
            harness
                .write_permit()
                .await
                .as_ref()
                .is_err_and(permit_held),
            "one permit at a time"
        );
        let queued = sign_eoa_tx_to_raw_rlp(&sender, &TxEip1559 { nonce: 1, ..tx }).unwrap();
        assert_pending_duplicate_is_refused(
            &harness,
            &handed_out,
            AlloyBytes::from(queued.raw_eip2718),
            queued.tx_hash,
        )
        .await;

        let sent: B256 = handed_out
            .request(
                "eth_sendRawTransaction",
                (AlloyBytes::from(signed.raw_eip2718),),
            )
            .await
            .unwrap();
        assert_eq!(sent, signed.tx_hash);
        permit.release().await.unwrap();
        assert!(
            harness.chain_writes().unsettled().is_empty(),
            "released once it settled"
        );
        let receipt = harness
            .wait_for_receipt(sent, Duration::from_secs(1))
            .await
            .unwrap();
        assert!(receipt.status(), "the permitted send landed");
        harness.create_funded_eoa(U256::from(1_u8)).await.unwrap();
        harness.finish().await.unwrap();
    }

    async fn assert_pending_duplicate_is_refused(
        harness: &EphemeralAnvilHarness,
        client: &RpcClient,
        queued_raw: AlloyBytes,
        expected_hash: B256,
    ) {
        let queued_hash: B256 = client
            .request("eth_sendRawTransaction", (queued_raw.clone(),))
            .await
            .unwrap();
        assert_eq!(queued_hash, expected_hash);
        let receipt: Option<TransactionReceipt> = client
            .request("eth_getTransactionReceipt", (queued_hash,))
            .await
            .unwrap();
        assert!(receipt.is_none(), "nonce gap keeps the transaction pending");
        let duplicate = client
            .request::<_, B256>("eth_sendRawTransaction", (queued_raw,))
            .await
            .unwrap_err();
        assert!(
            duplicate
                .to_string()
                .contains("already has an unsettled submission")
        );
        assert_eq!(harness.chain_writes().unsettled(), [queued_hash]);
    }

    /// P2-5: the gateway the harness hands out serves reads and signed sends, and nothing else:
    /// clock RPCs, cheats, batches and other paths never reach the node.
    #[tokio::test]
    async fn spawn_gateway_serves_reads_and_signed_sends_only() {
        use std::io::{Read, Write};
        let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_mainnet())
            .await
            .unwrap();
        let head = harness.latest_header().await.unwrap();
        let client = RpcClient::new_http_with_client(
            build_strict_erpc_http_client().unwrap(),
            harness.rpc_url().clone(),
        );
        let number: alloy_primitives::U64 =
            client.request_noparams("eth_blockNumber").await.unwrap();
        assert_eq!(number.to::<u64>(), head.block_number, "reads are served");
        let someone = Address::repeat_byte(0x22);
        for (method, params) in [
            // The clock RPCs are ChainClock's alone. ADR-003 C8 names no other node method,
            // so neither does this test: anything outside NodeMethod is refused the same way.
            (crate::clock::MINE, serde_json::json!([])),
            (crate::clock::INCREASE_TIME, serde_json::json!([60])),
            (
                "eth_sendTransaction",
                serde_json::json!([{ "from": someone }]),
            ),
            ("eth_sign", serde_json::json!([someone, "0x00"])),
            ("personal_sign", serde_json::json!(["0x00", someone])),
            (
                "debug_traceCall",
                serde_json::json!([{ "to": someone }, "latest"]),
            ),
            ("ETH_BLOCKNUMBER", serde_json::json!([])),
        ] {
            let err = client
                .request::<_, serde_json::Value>(method, params)
                .await
                .unwrap_err();
            assert_eq!(
                err.as_error_resp().map(|resp| resp.code),
                Some(-32_601),
                "{method}: {err}"
            );
        }
        let post = |path: &str, body: &str| {
            let port = harness.rpc_url().port().unwrap();
            let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            write!(
                stream,
                "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            let mut reply = String::new();
            stream.read_to_string(&mut reply).unwrap();
            reply
        };
        let batch = format!(
            r#"[{{"jsonrpc":"2.0","id":1,"method":"{}","params":[]}}]"#,
            crate::clock::MINE
        );
        let reply = post(harness.rpc_url().path(), &batch);
        assert!(reply.contains("-32600"), "a batch is refused: {reply}");
        let reply = post(
            "/",
            r#"{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber"}"#,
        );
        assert!(
            reply.starts_with("HTTP/1.1 404"),
            "only the random path is served: {reply}"
        );
        assert_eq!(
            harness.latest_header().await.unwrap().block_hash,
            head.block_hash,
            "nothing reached the node"
        );
        harness.finish().await.unwrap();
    }

    /// Polls `future` once.
    async fn poll_once<F: Future + ?Sized>(
        mut future: std::pin::Pin<&mut F>,
    ) -> std::task::Poll<F::Output> {
        std::future::poll_fn(|cx| std::task::Poll::Ready(future.as_mut().poll(cx))).await
    }

    /// P2-2: a harness send dropped at any poll leaves either nothing sent, or a transaction the
    /// gate tracks until its receipt is in; the next write waits for that receipt, so a dropped
    /// send never lands inside a later write (a clock advance included).
    #[tokio::test]
    async fn spawn_a_dropped_send_is_settled_before_the_next_write() {
        let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_mainnet())
            .await
            .unwrap();
        let port = harness.node_port();
        let clock = crate::clock::ChainClock::new(&harness).unwrap();
        let mut cut_while_tracked = 0_u32;
        for at in 1_u32.. {
            let start = block_number_on(port).await;
            let mut send = Box::pin(harness.create_funded_eoa(U256::from(1_u8)));
            let mut finished = false;
            for _ in 0..at {
                if poll_once(send.as_mut()).await.is_ready() {
                    finished = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            if finished {
                break;
            }
            drop(send);
            let tracked = harness.chain_writes().unsettled();
            let started = Instant::now();
            let landed = loop {
                if block_number_on(port).await > start {
                    break true;
                }
                // A tracked send is on its way and must land; an untracked one must not.
                let waited = if tracked.is_empty() { 300 } else { 10_000 };
                if started.elapsed() > Duration::from_millis(waited) {
                    break false;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            };
            assert_eq!(
                landed,
                !tracked.is_empty(),
                "dropped at poll {at}: tracked {tracked:?}, landed {landed}"
            );
            cut_while_tracked = cut_while_tracked.saturating_add(u32::from(landed));
            let mined = clock.mine(1).await.unwrap();
            assert!(
                harness.chain_writes().unsettled().is_empty(),
                "dropped at poll {at}: the next write settled it first"
            );
            assert_eq!(
                mined.number,
                start.saturating_add(1).saturating_add(u64::from(landed)),
                "dropped at poll {at}"
            );
        }
        assert!(cut_while_tracked > 0, "some drop left a send in flight");
        harness.finish().await.unwrap();
    }

    /// P2-2: a submitted transaction that never shows its receipt could land in any later block,
    /// so the next writer retires the node: it is frozen and every call is refused.
    #[tokio::test]
    async fn spawn_a_transaction_that_never_settles_retires_the_node() {
        let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_mainnet())
            .await
            .unwrap();
        let head = harness.latest_header().await.unwrap();
        let handed_out = harness.build_erpc_client().unwrap();
        let ghost = B256::repeat_byte(0xee);
        harness
            .chain_writes()
            .settle_within(Duration::from_millis(200));
        harness.chain_writes().record_submitted(ghost);
        let clock = crate::clock::ChainClock::new(&harness).unwrap();

        let mut sent = harness
            .link()
            .pause_after_send(NodeMethod::GetTransactionReceipt);
        let mined = tokio::time::timeout(Duration::from_secs(2), clock.mine(1))
            .await
            .expect("settlement timeout includes a stalled receipt RPC");
        sent.try_recv().expect("receipt request reached the node");

        assert!(
            matches!(&mined, Err(ForkProofError::Write(WriteRefusal::Unsettled { tx_hash })) if *tx_hash == ghost),
            "{mined:?}"
        );
        assert!(harness.latest_header().await.is_err(), "reads refused");
        assert!(
            handed_out
                .fetch_snapshot_header(Chain::EthereumMainnet, BlockNumberOrTag::Latest)
                .await
                .is_err(),
            "handed-out clients refused"
        );
        let other = RpcClient::new_http_with_client(
            build_strict_erpc_http_client().unwrap(),
            harness.node_url(),
        );
        let mined = tokio::time::timeout(
            Duration::from_millis(300),
            other.request_noparams::<serde_json::Value>(crate::clock::MINE),
        )
        .await;
        assert!(
            mined.is_err(),
            "the frozen node mined for another client: {mined:?}"
        );
        assert!(harness.finish().await.is_err(), "finish reports it");
        assert!(
            head.block_number > 0,
            "the node served a head before it was retired"
        );
    }

    /// `finish` stops the node the harness started, with SIGTERM, once the proof is done.
    #[tokio::test]
    async fn spawn_finish_stops_the_node_it_started() {
        let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_mainnet())
            .await
            .unwrap();
        let port = harness.node_port();
        harness.latest_header().await.unwrap();
        harness.finish().await.unwrap();
        assert!(
            std::net::TcpStream::connect(("127.0.0.1", port)).is_err(),
            "the node no longer listens"
        );
    }

    /// A stock "node" that runs `script` (it ignores anvil's arguments), with a short timeout.
    fn scripted_node(script: &str) -> (TempDir, AnvilLaunchConfig) {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("anvil");
        std::fs::write(&bin, script).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut cfg = AnvilLaunchConfig::local_mainnet();
        cfg.node = AnvilNode::Stock { bin };
        cfg.startup_timeout = Duration::from_millis(250);
        (dir, cfg)
    }

    /// P1-1: while the harness's own node has not bound the reserved port (a fork still loading
    /// its upstream), another process's node answering there is never taken for it.
    #[tokio::test]
    async fn spawn_never_talks_to_a_node_it_did_not_start() {
        let foreign = ForeignNode::start().await;
        let (_dir, cfg) = scripted_node("#!/bin/sh\nexec sleep 30\n");
        let executable = Arc::new(cfg.node.qualify().unwrap());

        let launched = EphemeralAnvilHarness::launch(&cfg, &executable, foreign.port).await;

        assert!(
            matches!(launched, Err(ForkProofError::Timeout { .. })),
            "the harness accepted a node it did not start: {launched:?}"
        );
    }

    /// The child must report listening on exactly the reserved loopback address.
    #[tokio::test]
    async fn spawn_refuses_a_child_listening_elsewhere() {
        let foreign = ForeignNode::start().await;
        let (_dir, cfg) =
            scripted_node("#!/bin/sh\necho 'Listening on 127.0.0.1:1'\nexec sleep 30\n");
        let executable = Arc::new(cfg.node.qualify().unwrap());

        let launched = EphemeralAnvilHarness::launch(&cfg, &executable, foreign.port).await;

        assert!(
            matches!(
                &launched,
                Err(ForkProofError::AnvilProcess { detail })
                    if detail.contains("`Listening on 127.0.0.1:1`")
            ),
            "{launched:?}"
        );
    }

    #[tokio::test]
    async fn spawn_refuses_a_base_aware_node_off_a_pinned_base_fork() {
        let mut cfg = AnvilLaunchConfig::base_denim_fork(
            PathBuf::from("/nonexistent"),
            String::from("http://127.0.0.1:1"),
            PinnedForkBlock::new(1, B256::ZERO),
            PathBuf::from("/nonexistent-cache"),
        );
        cfg.chain = Chain::EthereumMainnet;
        let err = EphemeralAnvilHarness::spawn(cfg).await.unwrap_err();
        assert!(
            matches!(
                err,
                ForkProofError::LaunchConfig {
                    reason: LaunchRefusal::BaseAwareOffBase
                }
            ),
            "{err}"
        );
        let mut cfg = AnvilLaunchConfig::local_base();
        cfg.node = AnvilNode::BaseAware {
            bin_dir: PathBuf::from("/nonexistent"),
            upgrade: BaseUpgradeName::Denim,
        };
        let err = EphemeralAnvilHarness::spawn(cfg).await.unwrap_err();
        assert!(
            matches!(
                err,
                ForkProofError::LaunchConfig {
                    reason: LaunchRefusal::BaseAwareUnpinned
                }
            ),
            "{err}"
        );
    }

    #[tokio::test]
    async fn wait_until_ready_aborts_on_early_exit_and_honors_short_timeout() {
        // 1. Immediate non-zero exit wakes via Notify EOF instead of waiting for startup_timeout.
        let (_dir1, mut cfg1) = scripted_node("#!/bin/sh\necho 'boom' >&2\nexit 7\n");
        cfg1.startup_timeout = Duration::from_secs(5);
        let exe1 = Arc::new(cfg1.node.qualify().unwrap());
        let port1 = reserve_loopback_port().unwrap();
        let started = Instant::now();
        let err1 = EphemeralAnvilHarness::launch(&cfg1, &exe1, port1)
            .await
            .unwrap_err();
        assert!(
            matches!(err1, ForkProofError::AnvilProcess { ref detail } if detail.contains("boom")),
            "expected early-exit AnvilProcess error with stderr, got {err1:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "early exit should abort promptly via Notify, took {:?}",
            started.elapsed()
        );

        // 2. Silent child strictly honors a short startup_timeout without overshooting.
        let (_dir2, mut cfg2) = scripted_node("#!/bin/sh\nexec sleep 5\n");
        cfg2.startup_timeout = Duration::from_millis(80);
        let exe2 = Arc::new(cfg2.node.qualify().unwrap());
        let port2 = reserve_loopback_port().unwrap();
        let timeout_start = Instant::now();
        let err2 = EphemeralAnvilHarness::launch(&cfg2, &exe2, port2)
            .await
            .unwrap_err();
        assert!(
            matches!(err2, ForkProofError::Timeout { .. }),
            "expected Timeout for silent child, got {err2:?}"
        );
        assert!(
            timeout_start.elapsed() < Duration::from_secs(2),
            "short startup_timeout should return promptly, took {:?}",
            timeout_start.elapsed()
        );
    }

    #[test]
    fn swar_string_special_matches_scalar_across_all_bytes_and_offsets() {
        for pos in 0..75_usize {
            for b in 0_u8..=u8::MAX {
                let mut buf = vec![b'a'; 80];
                if let Some(slot) = buf.get_mut(pos) {
                    *slot = b;
                }
                let expected =
                    (!(0x20..0x80).contains(&b) || b == b'"' || b == b'\\').then_some(pos);
                assert_eq!(
                    TraceScanner::find_string_special(&buf),
                    expected,
                    "mismatch at pos={pos} byte=0x{b:02x}"
                );
            }
        }
    }

    #[test]
    fn iterative_trace_scanner_depth_unicode_utf8_and_fallback_parity() {
        let holder = Address::from([0x42_u8; 20]);
        let holder_hex = format!("{holder:#x}");

        let build_chain = |depth: usize, extra_depth: usize| -> Vec<u8> {
            let mut body = Vec::new();
            body.extend_from_slice(br#"{"jsonrpc":"2.0","id":1,"result":{"type":"CALL","meta":"#);
            body.extend(std::iter::repeat_n(b'[', extra_depth));
            body.extend_from_slice(b"1");
            body.extend(std::iter::repeat_n(b']', extra_depth));
            body.extend_from_slice(br#","calls":["#);
            for d in 0..depth {
                body.extend_from_slice(br#"{"type":"CALL","to":""#);
                body.extend_from_slice(holder_hex.as_bytes());
                body.extend_from_slice(br#"","value":"0x1""#);
                if d.saturating_add(1) < depth {
                    body.extend_from_slice(br#","calls":["#);
                }
            }
            for d in 0..depth {
                if d == 0 {
                    body.push(b'}');
                } else {
                    body.extend_from_slice(br"]}");
                }
            }
            body.extend_from_slice(br"]}}");
            body
        };

        // Depths 49..=61 stay on the zero-alloc iterative fast path and match serde_json exactly.
        for depth in [1_usize, 48, 49, 58, 61] {
            let body = build_chain(depth, 0);
            let fast = scan_rpc_call_tracer_inflow(&body, holder);
            let expected = U256::from(u64::try_from(depth).expect("u64"));
            assert_eq!(fast, FastTraceScan::Inflow(expected), "depth={depth}");
            let via_decode = decode_native_inflow_reply(&body, holder).expect("valid trace");
            let via_serde: CallFrame =
                decode(NodeMethod::DebugTraceTransaction, &body).expect("serde valid");
            assert_eq!(via_decode, inflow_from_subcalls(&via_serde, holder));
        }

        // Extra JSON depth 96 stays on fast path; depth 130 exceeds serde_json recursion limit.
        let deep_extra_ok = build_chain(2, 96);
        assert_eq!(
            scan_rpc_call_tracer_inflow(&deep_extra_ok, holder),
            FastTraceScan::Inflow(U256::from(2_u64))
        );
        let deep_extra_too_deep = build_chain(2, 130);
        assert_eq!(
            scan_rpc_call_tracer_inflow(&deep_extra_too_deep, holder),
            FastTraceScan::Fallback
        );
        assert_eq!(
            decode_native_inflow_reply(&deep_extra_too_deep, holder).is_err(),
            decode::<CallFrame>(NodeMethod::DebugTraceTransaction, &deep_extra_too_deep).is_err()
        );

        // CallFrame depth 70 exceeds serde_json's 128-container limit and must match serde error.
        let too_deep_chain = build_chain(70, 0);
        assert_eq!(
            scan_rpc_call_tracer_inflow(&too_deep_chain, holder),
            FastTraceScan::Fallback
        );
        assert!(decode_native_inflow_reply(&too_deep_chain, holder).is_err());
    }

    #[test]
    fn iterative_trace_scanner_unicode_and_utf8_parity() {
        let holder = Address::from([0x42_u8; 20]);
        let holder_hex = format!("{holder:#x}");
        let push_u_escape = |dst: &mut Vec<u8>, hex: &[u8]| {
            dst.push(b'\\');
            dst.push(b'u');
            dst.extend_from_slice(hex);
        };

        // Valid BMP unicode escape, surrogate pair, and 2/3/4-byte UTF-8 stay on fast path.
        let mut valid_unicode = Vec::new();
        valid_unicode.extend_from_slice(
            br#"{"jsonrpc":"2.0","id":1,"result":{"type":"CALL","calls":[{"type":"CALL","to":""#,
        );
        valid_unicode.extend_from_slice(holder_hex.as_bytes());
        valid_unicode.extend_from_slice(br#"","value":"0x5","error":"rev "#);
        push_u_escape(&mut valid_unicode, b"0041");
        push_u_escape(&mut valid_unicode, b"D83D");
        push_u_escape(&mut valid_unicode, b"DE00");
        valid_unicode.extend_from_slice(" ≥ €".as_bytes());
        valid_unicode.extend_from_slice(br#""},{"type":"CALL","to":""#);
        valid_unicode.extend_from_slice(holder_hex.as_bytes());
        valid_unicode.extend_from_slice(br#"","value":"0x7"}]}}"#);
        assert_eq!(
            scan_rpc_call_tracer_inflow(&valid_unicode, holder),
            FastTraceScan::Inflow(U256::from(7_u64))
        );
        assert_eq!(
            decode_native_inflow_reply(&valid_unicode, holder).expect("valid unicode"),
            Some(U256::from(7_u64))
        );

        // Unpaired surrogates and invalid UTF-8 must bail to Fallback and reject identically.
        for bad_hex in [b"D800".as_slice(), b"DC00".as_slice(), b"123g".as_slice()] {
            let mut bad = Vec::new();
            bad.extend_from_slice(br#"{"jsonrpc":"2.0","id":1,"result":{"type":"CALL","error":""#);
            push_u_escape(&mut bad, bad_hex);
            bad.extend_from_slice(br#""}}"#);
            assert_eq!(
                scan_rpc_call_tracer_inflow(&bad, holder),
                FastTraceScan::Fallback
            );
            assert!(decode_native_inflow_reply(&bad, holder).is_err());
        }
        let mut bad_utf8 = Vec::new();
        bad_utf8.extend_from_slice(br#"{"jsonrpc":"2.0","id":1,"result":{"type":"CALL","error":""#);
        bad_utf8.extend_from_slice(&[0xC0, 0xAF]);
        bad_utf8.extend_from_slice(br#""}}"#);
        assert_eq!(
            scan_rpc_call_tracer_inflow(&bad_utf8, holder),
            FastTraceScan::Fallback
        );
        assert!(decode_native_inflow_reply(&bad_utf8, holder).is_err());
    }
}
