//! Shared `rkyv 0.8.18` (`bytecheck`) checkpoint, snapshot publication, discovery, risk-signal,
//! and bi-directional watchlist IPC schemas locked verbatim across `SPEC-14`, `SPEC-15`, and
//! `ADR-030`.
//!
//! Zero `dyn`, zero `unsafe`, zero floating-point fields, zero custody reachability.

#![expect(
    clippy::exhaustive_enums,
    reason = "closed ExEx checkpoint and IPC wire ontologies and rkyv Archive-generated mirror enums"
)]
#![expect(
    missing_docs,
    reason = "rkyv 0.8 Archive derive generates undocumented Resolver enum struct-variant fields alongside documented public types"
)]

use hpm_domain::AlertSeverity;
use hpm_pool_state::{AddressBytes, B256Bytes, PoolSnapshot, U256Bytes};
use rkyv::rancor::Error as RkyvError;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};

use crate::error::ExExCoreError;
use crate::ipc::{INDEXER_LANE_BULK, INDEXER_LANE_PRIORITY};

/// Domain separator for [`BlockStateDeltaHeader::compute_payload_blake3`].
const BLOCK_DELTA_BLAKE3_DOMAIN: &[u8] = b"hpm.exex.block_delta.v1";

/// Unified durable `ExEx` checkpoint committed atomically in `redb` (`Durability::Immediate`)
/// strictly BEFORE emitting `ExExEvent::FinishedHeight` (`SPEC-14 §5.2`, `SPEC-15 §5.2`).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ExExCheckpoint {
    /// Numeric EVM chain ID (`1`, `10`, `8453`, `42161`).
    pub chain_id: u64,
    /// Last durably processed canonical block number.
    pub block_number: u64,
    /// Last durably processed canonical block hash.
    pub block_hash: B256Bytes,
    /// Parent hash of [`Self::block_hash`].
    pub parent_hash: B256Bytes,
    /// State root of [`Self::block_hash`].
    pub state_root: B256Bytes,
    /// Monotonic reorg epoch incremented on every `CanonicalReorged` / `CanonicalReverted`.
    pub reorg_epoch: u64,
    /// Monotonic `redb` WAL generation counter.
    pub wal_generation: u64,
    /// Last height emitted to Reth's `ExExEvent::FinishedHeight` pruning barrier.
    pub finished_height: u64,
    /// Relative or absolute path of the latest crash-atomic `.rkyv` snapshot file.
    pub rkyv_snapshot_file: String,
    /// Last acknowledged [`SentinelWatchlistSync`] revision.
    pub watchlist_revision: u64,
}

impl ExExCheckpoint {
    /// Serializes this checkpoint with `rkyv 0.8.18`.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::WalOrCheckpointCorrupt`] (`E9001`) if serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, ExExCoreError> {
        rkyv::to_bytes::<RkyvError>(self).map_err(|err| {
            ExExCoreError::WalOrCheckpointCorrupt(format!("serialize checkpoint: {err}"))
        })
    }

    /// Validates (`bytecheck`) and deserializes an [`ExExCheckpoint`] from `rkyv` bytes,
    /// decoding zero-copy without copying into a fresh `AlignedVec<16>` when already 16-byte aligned.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::WalOrCheckpointCorrupt`] (`E9001`) if validation fails.
    pub fn from_rkyv_bytes(bytes: &[u8]) -> Result<Self, ExExCoreError> {
        if bytes.as_ptr().align_offset(16) == 0 {
            return Self::from_aligned_rkyv_bytes(bytes);
        }
        let mut aligned = AlignedVec::<16>::with_capacity(bytes.len());
        aligned.extend_from_slice(bytes);
        Self::from_aligned_rkyv_bytes(aligned.as_slice())
    }

    fn from_aligned_rkyv_bytes(bytes: &[u8]) -> Result<Self, ExExCoreError> {
        let archived = rkyv::access::<ArchivedExExCheckpoint, RkyvError>(bytes).map_err(|err| {
            ExExCoreError::WalOrCheckpointCorrupt(format!("checkpoint bytecheck failed: {err}"))
        })?;
        rkyv::deserialize::<Self, RkyvError>(archived).map_err(|err| {
            ExExCoreError::WalOrCheckpointCorrupt(format!("checkpoint deserialize failed: {err}"))
        })
    }
}

/// Versioned header emitted on every immutable `SPEC-15` snapshot publication (`PoolSnapshot` v8).
/// Locked 1:1 with `SPEC-14 §5.2` and `SPEC-15 §5.2`.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct PublishedSnapshotHeader {
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Canonical block height at which the snapshot was materialized.
    pub block_number: u64,
    /// Canonical block hash at which the snapshot was materialized.
    pub block_hash: B256Bytes,
    /// Parent block hash for continuity checks.
    pub parent_hash: B256Bytes,
    /// Block state root.
    pub state_root: B256Bytes,
    /// Block Unix timestamp in seconds.
    pub timestamp: u64,
    /// Monotonic published snapshot generation.
    pub generation: u64,
    /// Must equal [`PoolSnapshot::FORMAT_VERSION`] (`8`).
    pub format_version: u32,
    /// BLAKE3 integrity digest of the serialized `PoolSnapshot` archive at
    /// [`Self::rkyv_snapshot_path`].
    pub pool_snapshot_blake3: B256Bytes,
    /// Crash-atomic `.rkyv` snapshot path (`/run/hpm/snapshots/<chain>-<generation>.rkyv`),
    /// read safely via `PoolSnapshot::read_aligned_file` + `PoolSnapshot::access_archived`
    /// (zero `unsafe` `mmap`).
    pub rkyv_snapshot_path: String,
    /// Optional crash-atomic `.rkyv` path for the paired `BridgeStateSnapshot`.
    pub bridge_snapshot_path: Option<String>,
    /// Optional crash-atomic `.rkyv` path for the paired `ProtocolStateSnapshot`.
    pub protocol_snapshot_path: Option<String>,
}

impl PublishedSnapshotHeader {
    /// Verifies that [`Self::format_version`] equals [`PoolSnapshot::FORMAT_VERSION`] (`8`).
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::WalOrCheckpointCorrupt`] (`E9001`) on version mismatch.
    pub fn validate_format_version(&self) -> Result<(), ExExCoreError> {
        if self.format_version != PoolSnapshot::FORMAT_VERSION {
            return Err(ExExCoreError::WalOrCheckpointCorrupt(format!(
                "unsupported PoolSnapshot format_version {}, expected {}",
                self.format_version,
                PoolSnapshot::FORMAT_VERSION
            )));
        }
        Ok(())
    }
}

/// Trust classification preventing unknown heuristic pools from poisoning automated routing
/// (`SPEC-14 §5.2`, `SPEC-15 §3.1 & §5.2`).
#[repr(u8)]
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub enum DiscoveryTrustTier {
    /// Factory/contract bytecode-pinned in `contracts/manifest.toml` (eligible for `active_pools`).
    ManifestPinned = 0,
    /// Enumerated from a live-RPC-verified factory in `hpm_protocols::amm_registry::AMM_VENUES`.
    RegistryVerified = 1,
    /// Discovered via Tier-2 `CREATE`/`CREATE2` bytecode fingerprinting (analytics/discovery only;
    /// NEVER admitted to `PoolBitmaps::active_pools` without explicit pin/allowlist).
    UnverifiedHeuristic = 2,
}

impl DiscoveryTrustTier {
    /// Alias for [`Self::ManifestPinned`] (manifest-pinned bytecode provenance).
    pub const VERIFIED_MANIFEST: Self = Self::ManifestPinned;

    /// Alias for [`Self::RegistryVerified`] (verified protocol factory provenance).
    pub const VERIFIED_FACTORY: Self = Self::RegistryVerified;

    /// Returns `true` iff entities at this trust tier may be admitted to `PoolBitmaps::active_pools`
    /// once safety checks (`E3033`/`E3034`/`HOOK_SAFE`) pass.
    #[must_use]
    pub const fn is_routing_eligible(self) -> bool {
        !matches!(self, Self::UnverifiedHeuristic)
    }
}

/// Bridge contract role classification carried inside [`DiscoveredEntityKind::BridgeContract`]
/// (`SPEC-15 §5.3`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum BridgeContractRole {
    /// Canonical L1 rollup portal (`OptimismPortal`, `DelayedInbox`/`Bridge`).
    CanonicalPortal = 0,
    /// Canonical standard/gateway bridge (`L1StandardBridge`, `L2StandardBridge`, `L1GatewayRouter`).
    CanonicalBridge = 1,
    /// Liquidity/intent spoke or router (`Across SpokePool`, `CCIP Router`, `EverclearSpoke`,
    /// `RelayRouter`).
    SpokeOrRouter = 2,
    /// Burn/mint token messenger (`CCTP TokenMessengerV2`).
    TokenMessenger = 3,
    /// Cross-domain message transmitter/endpoint (`CCTP MessageTransmitterV2`, `LayerZero EndpointV2`).
    MessageTransmitter = 4,
    /// Liquidity pool (`StargatePool`, `Across HubPool`).
    LiquidityPool = 5,
    /// Warp route or interchain security module (`Hyperlane Mailbox` / `ISM` / `NTT`).
    WarpRouteOrIsm = 6,
}

/// Rich discovered entity classification shared by `hpm-exex-indexer` provenance tables and
/// downstream consumers (`SPEC-15 §5.3`).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum DiscoveredEntityKind {
    /// Discovered AMM / DEX liquidity pool across all 14 `PoolKindTag` partitions / 29 wire ABIs.
    AmmPool {
        /// Pool contract (or singleton manager) address.
        address: AddressBytes,
        /// Optional singleton pool identifier (Uniswap v4 / Balancer / `PancakeSwap` Infinity).
        singleton_pool_id: Option<B256Bytes>,
        /// Encoded `hpm_pool_state::PoolKindTag` discriminant.
        pool_kind_tag: u8,
        /// Encoded `hpm_domain::SwapWireAbi` discriminant.
        wire_abi: u8,
        /// Ordered constituent ERC-20 / native asset addresses.
        tokens: Vec<AddressBytes>,
        /// Anti-honeypot trust tier (`UnverifiedHeuristic` quarantined from `active_pools`).
        trust_tier: DiscoveryTrustTier,
    },
    /// Discovered canonical or liquidity/messaging bridge contract.
    BridgeContract {
        /// Encoded bridge protocol identifier tag.
        protocol_tag: u8,
        /// Bridge contract address.
        address: AddressBytes,
        /// Structural role of the bridge contract.
        role: BridgeContractRole,
    },
    /// Discovered lending market (Aave v3/v4, Morpho Blue, Compound v2/v3, Euler v2).
    LendingMarket {
        /// Encoded `hpm_domain::ProtocolId` tag.
        protocol_id: u8,
        /// Pool / Comet / `EVault` / Morpho contract address.
        market_address: AddressBytes,
        /// Optional isolated market identifier (e.g., Morpho Blue `Id`).
        market_id: Option<B256Bytes>,
        /// Collateral asset address.
        collateral_asset: AddressBytes,
        /// Borrow/debt asset address.
        debt_asset: AddressBytes,
    },
    /// Discovered ERC-4626, Convex, or Makina vault contract.
    VaultContract {
        /// Vault contract address.
        address: AddressBytes,
        /// Underlying asset address (`asset()`).
        underlying_asset: AddressBytes,
        /// Share token address (equal to `address` for standard ERC-4626).
        share_token: AddressBytes,
    },
    /// Discovered price oracle feed (Chainlink, Pyth, Chronicle, CLMM TWAP).
    OracleFeed {
        /// Oracle contract address.
        address: AddressBytes,
        /// Optional feed identifier (e.g., Pyth `bytes32` feed ID).
        feed_id: Option<B256Bytes>,
        /// Base asset priced by this oracle.
        base_asset: AddressBytes,
        /// Quote asset / numeraire of this oracle.
        quote_asset: AddressBytes,
    },
    /// Discovered governance timelock, access-control admin, or Safe guard controller.
    GovernanceOrTimelock {
        /// Timelock or controller contract address.
        address: AddressBytes,
        /// Observed minimum execution delay in seconds (`0` if immediate).
        min_delay_secs: u64,
    },
}

impl DiscoveredEntityKind {
    /// Returns the canonical compact numeric `kind_tag` paired with [`DiscoveredEntityEvent`].
    #[must_use]
    pub const fn kind_tag(&self) -> u16 {
        match self {
            Self::AmmPool { .. } => 1,
            Self::BridgeContract { .. } => 2,
            Self::LendingMarket { .. } => 3,
            Self::VaultContract { .. } => 4,
            Self::OracleFeed { .. } => 5,
            Self::GovernanceOrTimelock { .. } => 6,
        }
    }
}

/// Compact `rkyv`-archived discovery notification carried on IPC `lane_id = 1`
/// (`SPEC-14 §5.2`, `SPEC-15 §5.2`).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct DiscoveredEntityEvent {
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Block number where the entity was discovered.
    pub block_number: u64,
    /// Canonical block hash where the entity was discovered.
    pub block_hash: B256Bytes,
    /// Deterministic 32-byte unique entity key.
    pub entity_key: B256Bytes,
    /// Primary contract address of the discovered entity.
    pub address: AddressBytes,
    /// Compact entity kind tag matching [`DiscoveredEntityKind::kind_tag`].
    pub kind_tag: u16,
    /// Anti-honeypot trust tier.
    pub trust_tier: DiscoveryTrustTier,
}

/// Incremental per-block state delta frame streamed on IPC `lane_id = 1` (`SPEC-14 §5.2`,
/// `SPEC-15 §5.2`).
///
/// Enables long-lived subscribers to update `PoolSnapshot` in-memory and invalidate
/// `HotExitCache` entries in `< 0.5 ms` without re-reading full `.rkyv` files.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct BlockStateDeltaHeader {
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Block number for which this delta applies.
    pub block_number: u64,
    /// Canonical block hash for which this delta applies.
    pub block_hash: B256Bytes,
    /// Parent block hash for continuity validation.
    pub parent_hash: B256Bytes,
    /// Monotonic snapshot generation after applying this delta.
    pub generation: u64,
    /// Dense `PoolId` indices mutated in this block (for incremental `HotExitCache` invalidation).
    pub touched_pool_ids: Vec<u32>,
    /// `rkyv`-archived `ReversibleBlockDelta` bytes.
    pub block_delta_rkyv: Vec<u8>,
    /// `rkyv`-archived `ReversibleAuxiliaryDelta` bytes.
    pub aux_delta_rkyv: Vec<u8>,
    /// BLAKE3 integrity digest over the delta payload bytes.
    pub payload_blake3: B256Bytes,
}

impl BlockStateDeltaHeader {
    /// Computes the canonical domain-separated BLAKE3 digest over [`Self::block_delta_rkyv`] and
    /// [`Self::aux_delta_rkyv`].
    #[must_use]
    pub fn compute_payload_blake3(&self) -> B256Bytes {
        let mut hasher = blake3::Hasher::new();
        hasher.update(BLOCK_DELTA_BLAKE3_DOMAIN);
        hasher.update(&self.chain_id.to_le_bytes());
        hasher.update(&self.block_number.to_le_bytes());
        hasher.update(&self.block_hash.0);
        let block_len = u64::try_from(self.block_delta_rkyv.len()).unwrap_or(u64::MAX);
        let aux_len = u64::try_from(self.aux_delta_rkyv.len()).unwrap_or(u64::MAX);
        hasher.update(&block_len.to_le_bytes());
        hasher.update(&self.block_delta_rkyv);
        hasher.update(&aux_len.to_le_bytes());
        hasher.update(&self.aux_delta_rkyv);
        B256Bytes(*hasher.finalize().as_bytes())
    }

    /// Verifies that [`Self::payload_blake3`] matches [`Self::compute_payload_blake3`].
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::IpcFraming`] (`E9007`) if the digest does not match.
    pub fn verify_payload_blake3(&self) -> Result<(), ExExCoreError> {
        let computed = self.compute_payload_blake3();
        if computed != self.payload_blake3 {
            return Err(ExExCoreError::IpcFraming(format!(
                "BlockStateDeltaHeader payload_blake3 mismatch: expected {}, computed {}",
                self.payload_blake3, computed
            )));
        }
        Ok(())
    }
}

/// `rkyv`-archived risk severity carried on IPC `lane_id = 0` (mapped to
/// [`hpm_domain::AlertSeverity`] at the `hpm-api` / CLI boundary).
#[repr(u8)]
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub enum RiskSeverity {
    /// Informational telemetry.
    Info = 0,
    /// Non-blocking warning requiring monitoring.
    Warning = 1,
    /// High-priority risk signal requiring immediate Sentinel evaluation.
    High = 2,
    /// Critical security mutation (e.g., `E3032`/`E3033`/`E3034`, pause, oracle break).
    Critical = 3,
}

impl From<RiskSeverity> for AlertSeverity {
    fn from(value: RiskSeverity) -> Self {
        match value {
            RiskSeverity::Info => Self::Info,
            RiskSeverity::Warning => Self::Warning,
            RiskSeverity::High | RiskSeverity::Critical => Self::Critical,
        }
    }
}

/// High-priority structural/admin risk alert emitted on dedicated IPC `lane_id = 0` from
/// `ExEx` #2 (`SPEC-15`) -> `ExEx` #1 (`SPEC-14`). Locked 1:1 across both specs.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ProtocolRiskSignal {
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Block number where the risk event occurred.
    pub block_number: u64,
    /// Canonical block hash where the risk event occurred.
    pub block_hash: B256Bytes,
    /// Transaction hash that triggered the risk event.
    pub tx_hash: B256Bytes,
    /// Zero-based index of the transaction within the block.
    pub tx_index: u32,
    /// Classified alert severity.
    pub severity: RiskSeverity,
    /// Structured risk event payload.
    pub kind: ProtocolRiskKind,
}

/// Structured protocol/admin/proxy/bridge/oracle risk taxonomy carried inside
/// [`ProtocolRiskSignal`] (`SPEC-14 §5.2`, `SPEC-15 §5.2`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum ProtocolRiskKind {
    /// EIP-1967, Compound Unitroller, or Safe proxy implementation slot changed (`E3032`).
    ProxyImplementationChanged {
        /// Proxy contract address.
        contract: AddressBytes,
        /// Encoded proxy kind identifier.
        proxy_kind: u8,
        /// Previous implementation address.
        old_impl: AddressBytes,
        /// Newly observed implementation address.
        new_impl: AddressBytes,
        /// Previous implementation runtime codehash.
        old_codehash: B256Bytes,
        /// New implementation runtime codehash.
        new_codehash: B256Bytes,
    },
    /// EIP-1967 Beacon contract upgraded, affecting all dependent child proxies (`E3032`).
    BeaconImplementationChanged {
        /// Beacon contract address.
        beacon: AddressBytes,
        /// Number of tracked child proxies invalidated by this beacon upgrade.
        affected_proxies_count: u32,
        /// Previous implementation address.
        old_impl: AddressBytes,
        /// Newly observed implementation address.
        new_impl: AddressBytes,
    },
    /// EIP-2535 Diamond proxy `DiamondCut` added, replaced, or removed facet selectors (`E3032`).
    DiamondFacetCut {
        /// Diamond proxy address.
        diamond: AddressBytes,
        /// Affected 4-byte function selectors.
        affected_selectors: Vec<[u8; 4]>,
    },
    /// Watched lending/vault/AMM protocol paused, frozen, or changed supply/borrow caps.
    ProtocolPausedOrCapChanged {
        /// Encoded `hpm_domain::ProtocolId` tag.
        protocol_id: u8,
        /// Affected pool, market, or vault address.
        target: AddressBytes,
        /// Protocol-specific pause/freeze bitmask.
        pause_mask: u16,
        /// Updated supply cap, if changed.
        new_supply_cap: Option<U256Bytes>,
        /// Updated borrow cap, if changed.
        new_borrow_cap: Option<U256Bytes>,
    },
    /// Timelock operation scheduled, executed, cancelled, or minimum delay modified.
    GovernanceTimelockEvent {
        /// Timelock controller contract address.
        timelock: AddressBytes,
        /// Operation or transaction identifier hash.
        op_id: B256Bytes,
        /// Lifecycle stage of the timelock operation.
        stage: TimelockStage,
        /// Scheduled earliest execution Unix timestamp in seconds.
        eta_unix_secs: u64,
        /// Target contract of the timelock call.
        target: AddressBytes,
        /// 4-byte function selector invoked on `target`.
        selector: [u8; 4],
    },
    /// Price oracle jump, stale heartbeat, circuit-breaker hit, or L2 sequencer downtime.
    OracleAnomaly {
        /// Oracle contract address.
        oracle: AddressBytes,
        /// Optional feed identifier (e.g. Pyth feed ID).
        feed_id: Option<B256Bytes>,
        /// Previous normalized 1e18 price answer.
        old_answer_e18: U256Bytes,
        /// Newly observed normalized 1e18 price answer.
        new_answer_e18: U256Bytes,
        /// Absolute deviation in basis points.
        deviation_bps: u32,
        /// Elapsed staleness duration in seconds.
        stale_secs: u64,
    },
    /// Bridge pause, CCIP ARM curse, Hyperlane ISM change, disputed root, or rate-limit depletion
    /// (`E9207`).
    BridgeRiskStateChanged {
        /// Encoded bridge protocol identifier tag.
        protocol_tag: u8,
        /// Affected bridge contract address.
        contract: AddressBytes,
        /// Bridge pause/curse bitmask.
        pause_mask: u8,
        /// Remaining corridor rate-limit ratio in basis points (`0..=10_000`).
        rate_limit_remaining_bps: u16,
        /// Disputed Merkle root hash, if applicable.
        disputed_root: Option<B256Bytes>,
    },
    /// `SELFDESTRUCT` opcode or metamorphic redeployment detected (`E3033`).
    MetamorphicOrSelfdestructDetected {
        /// Flagged contract address.
        contract: AddressBytes,
        /// Runtime bytecode hash containing `SELFDESTRUCT`.
        codehash: B256Bytes,
    },
    /// Unexpected EIP-7702 (`0xef0100`) EOA delegation designator observed (`E3034`).
    UnexpectedEip7702Delegation {
        /// Delegated EOA account address.
        account: AddressBytes,
        /// Observed unpinned delegation target address.
        delegate: AddressBytes,
    },
}

/// Lifecycle stage of a governance timelock operation (`SPEC-14 §5.2`, `SPEC-15 §5.2`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum TimelockStage {
    /// Operation queued / scheduled (`CallScheduled` / `QueueTransaction`).
    Queued = 0,
    /// Operation executed (`CallExecuted` / `ExecuteTransaction`).
    Executed = 1,
    /// Operation cancelled (`Cancelled` / `CancelTransaction`).
    Cancelled = 2,
    /// Timelock minimum delay modified (`MinDelayChange`).
    MinDelayChanged = 3,
}

/// Explicit acknowledgment sent by `hpm-exex-indexer` on high-priority `lane_id = 0` once all
/// pools/contracts in a [`SentinelWatchlistSync`] revision have achieved `TickHydrationMode::Full`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct WatchlistAck {
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Acknowledged [`SentinelWatchlistSync::watchlist_revision`].
    pub revision: u64,
}

/// Top-level `rkyv`-archived IPC event stream from `ExEx` #2 (`SPEC-15`) -> `ExEx` #1 (`SPEC-14`)
/// and downstream consumers over `/run/hpm/exex-indexer.sock`. Locked 1:1 across both specs.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum IndexerIpcEvent {
    /// Atomic `PoolSnapshot` v8 publication notification (`lane_id = 1`).
    SnapshotPublished(PublishedSnapshotHeader),
    /// Newly discovered pool, bridge, lending market, vault, oracle, or timelock (`lane_id = 1`).
    EntityDiscovered(DiscoveredEntityEvent),
    /// Entities rolled back by a canonical chain reorg or revert (`lane_id = 0`, non-droppable).
    EntityReorged {
        /// Numeric EVM chain ID.
        chain_id: u64,
        /// Common-ancestor canonical block height restored after unwind.
        reverted_to_block: u64,
        /// Common-ancestor canonical block hash restored after unwind.
        reverted_to_hash: B256Bytes,
        /// Unique keys of entities modified or removed during the unwind.
        entity_keys: Vec<B256Bytes>,
    },
    /// High-priority structural/admin/proxy/oracle/bridge risk alert (`lane_id = 0`, non-droppable).
    ProtocolRiskSignal(ProtocolRiskSignal),
    /// Watchlist full-hydration synchronization acknowledgment (`lane_id = 0`, non-droppable).
    WatchlistAck {
        /// Numeric EVM chain ID.
        chain_id: u64,
        /// Acknowledged [`SentinelWatchlistSync::watchlist_revision`].
        revision: u64,
    },
    /// Incremental per-block state delta (`lane_id = 1`, coalesce-on-lag).
    BlockDelta(BlockStateDeltaHeader),
}

impl IndexerIpcEvent {
    /// Returns the canonical `HPMX` priority lane for this event:
    /// - `INDEXER_LANE_PRIORITY` (`0`, non-droppable) for `ProtocolRiskSignal`, `EntityReorged`,
    ///   and `WatchlistAck`.
    /// - `INDEXER_LANE_BULK` (`1`, coalesce-on-lag) for `SnapshotPublished`, `EntityDiscovered`,
    ///   and `BlockDelta`.
    #[must_use]
    pub const fn lane_id(&self) -> u8 {
        match self {
            Self::ProtocolRiskSignal(_)
            | Self::EntityReorged { .. }
            | Self::WatchlistAck { .. } => INDEXER_LANE_PRIORITY,
            Self::SnapshotPublished(_) | Self::EntityDiscovered(_) | Self::BlockDelta(_) => {
                INDEXER_LANE_BULK
            }
        }
    }

    /// Returns `true` iff this event belongs on the non-droppable high-priority control/risk lane
    /// (`lane_id = 0`).
    #[must_use]
    pub const fn is_priority_lane(&self) -> bool {
        self.lane_id() == INDEXER_LANE_PRIORITY
    }
}

impl From<WatchlistAck> for IndexerIpcEvent {
    fn from(ack: WatchlistAck) -> Self {
        Self::WatchlistAck {
            chain_id: ack.chain_id,
            revision: ack.revision,
        }
    }
}

/// Reverse `rkyv`-archived IPC control message from `ExEx` #1 (`SPEC-14`) -> `ExEx` #2 (`SPEC-15`)
/// forcing `TickHydrationMode::Full` and Channel-3 contention tracing on watched addresses.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct SentinelWatchlistSync {
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Monotonic revision echoed back in [`IndexerIpcEvent::WatchlistAck`] / [`WatchlistAck`].
    pub watchlist_revision: u64,
    /// Watched AMM pool contract addresses requiring full tick/bin hydration.
    pub watched_pools: Vec<AddressBytes>,
    /// Watched singleton pool identifiers (Uniswap v4 / Balancer / `PancakeSwap` Infinity).
    pub watched_singleton_pool_ids: Vec<B256Bytes>,
    /// Watched lending, vault, staking, governance, and proxy/beacon/diamond addresses.
    pub watched_protocols_and_proxies: Vec<AddressBytes>,
    /// Watched oracle contracts (Chainlink, Pyth, Chronicle).
    pub watched_oracles: Vec<AddressBytes>,
    /// Watched bridge portals, spokes, routers, and ISM contracts.
    pub watched_bridges: Vec<AddressBytes>,
    /// Watched holder custody accounts (Safes, Makina Calibers, EOAs).
    pub watched_custody_accounts: Vec<AddressBytes>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{deserialize_rkyv_payload, rkyv_to_aligned_bytes};

    #[test]
    fn checkpoint_and_ipc_events_round_trip_through_rkyv_bytecheck() {
        let ckpt = ExExCheckpoint {
            chain_id: 8453,
            block_number: 25_000_000,
            block_hash: B256Bytes([0x11; 32]),
            parent_hash: B256Bytes([0x10; 32]),
            state_root: B256Bytes([0x22; 32]),
            reorg_epoch: 3,
            wal_generation: 42,
            finished_height: 25_000_000,
            rkyv_snapshot_file: "/run/hpm/snapshots/base-42.rkyv".to_owned(),
            watchlist_revision: 7,
        };
        let ckpt_bytes = ckpt.to_rkyv_bytes().expect("serialize checkpoint");
        let ckpt_decoded =
            ExExCheckpoint::from_rkyv_bytes(ckpt_bytes.as_slice()).expect("decode checkpoint");
        assert_eq!(ckpt, ckpt_decoded);

        let risk = IndexerIpcEvent::ProtocolRiskSignal(ProtocolRiskSignal {
            chain_id: 8453,
            block_number: 25_000_001,
            block_hash: B256Bytes([0x33; 32]),
            tx_hash: B256Bytes([0x44; 32]),
            tx_index: 2,
            severity: RiskSeverity::Critical,
            kind: ProtocolRiskKind::ProxyImplementationChanged {
                contract: AddressBytes([0xAA; 20]),
                proxy_kind: 1,
                old_impl: AddressBytes([0xBB; 20]),
                new_impl: AddressBytes([0xCC; 20]),
                old_codehash: B256Bytes([0xDD; 32]),
                new_codehash: B256Bytes([0xEE; 32]),
            },
        });
        assert_eq!(risk.lane_id(), INDEXER_LANE_PRIORITY);
        let risk_bytes = rkyv_to_aligned_bytes(&risk).expect("serialize risk");
        let risk_decoded: IndexerIpcEvent =
            deserialize_rkyv_payload(&risk_bytes).expect("decode risk");
        assert_eq!(risk, risk_decoded);

        let ack_event = IndexerIpcEvent::from(WatchlistAck {
            chain_id: 8453,
            revision: 7,
        });
        assert!(ack_event.is_priority_lane());

        let mut delta = BlockStateDeltaHeader {
            chain_id: 8453,
            block_number: 25_000_001,
            block_hash: B256Bytes([0x33; 32]),
            parent_hash: B256Bytes([0x11; 32]),
            generation: 43,
            touched_pool_ids: vec![1, 5, 9],
            block_delta_rkyv: vec![1, 2, 3, 4],
            aux_delta_rkyv: vec![5, 6],
            payload_blake3: B256Bytes::default(),
        };
        delta.payload_blake3 = delta.compute_payload_blake3();
        delta
            .verify_payload_blake3()
            .expect("delta payload blake3 valid");
        let delta_event = IndexerIpcEvent::BlockDelta(delta);
        assert_eq!(delta_event.lane_id(), INDEXER_LANE_BULK);
        let delta_bytes = rkyv_to_aligned_bytes(&delta_event).expect("serialize delta");
        let delta_decoded: IndexerIpcEvent =
            deserialize_rkyv_payload(&delta_bytes).expect("decode delta");
        assert_eq!(delta_event, delta_decoded);

        let sync = SentinelWatchlistSync {
            chain_id: 8453,
            watchlist_revision: 7,
            watched_pools: vec![AddressBytes([0x01; 20])],
            watched_singleton_pool_ids: vec![B256Bytes([0x02; 32])],
            watched_protocols_and_proxies: vec![AddressBytes([0x03; 20])],
            watched_oracles: vec![AddressBytes([0x04; 20])],
            watched_bridges: vec![AddressBytes([0x05; 20])],
            watched_custody_accounts: vec![AddressBytes([0x06; 20])],
        };
        let sync_bytes = rkyv_to_aligned_bytes(&sync).expect("serialize watchlist sync");
        let sync_decoded: SentinelWatchlistSync =
            deserialize_rkyv_payload(&sync_bytes).expect("decode watchlist sync");
        assert_eq!(sync, sync_decoded);

        assert!(DiscoveryTrustTier::ManifestPinned.is_routing_eligible());
        assert!(DiscoveryTrustTier::RegistryVerified.is_routing_eligible());
        assert!(!DiscoveryTrustTier::UnverifiedHeuristic.is_routing_eligible());
        assert_eq!(
            AlertSeverity::from(RiskSeverity::High),
            AlertSeverity::Critical
        );
    }

    #[test]
    fn published_snapshot_header_rejects_wrong_format_version() {
        let mut header = PublishedSnapshotHeader {
            chain_id: 1,
            block_number: 100,
            block_hash: B256Bytes([1; 32]),
            parent_hash: B256Bytes([0; 32]),
            state_root: B256Bytes([2; 32]),
            timestamp: 1_750_000_000,
            generation: 1,
            format_version: PoolSnapshot::FORMAT_VERSION,
            pool_snapshot_blake3: B256Bytes([3; 32]),
            rkyv_snapshot_path: "/run/hpm/snapshots/mainnet-1.rkyv".to_owned(),
            bridge_snapshot_path: None,
            protocol_snapshot_path: None,
        };
        assert!(header.validate_format_version().is_ok());

        header.format_version = 7;
        let err = header.validate_format_version().unwrap_err();
        assert_eq!(err.diag_code(), hpm_domain::DiagCode::E9001);
    }
}
