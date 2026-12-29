#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Phase-7 Wave P7-B `ExEx` #2 universal direct + deep-call discovery and state indexer crate
//! (`SPEC-15`, `ADR-030`).

pub mod bridges;
pub mod discovery;
pub mod engine;
pub mod error;
pub mod extract;
pub mod materialize;
pub mod protocols;
pub mod publisher;
pub mod wal;

pub use bridges::{
    BridgeBlockOutcome, BridgeBlockUndo, BridgeCorridorState, BridgeIndexerStateSnapshot,
    BridgeProtocolTag, BridgeReceiptCasOutcome, BridgeStateIndexer, BridgeStateSnapshot,
    InFlightBridgeMessage, across_correlation_key, cctp_domain_to_chain_id,
    layerzero_eid_to_chain_id,
};
pub use discovery::{
    DiscoveredEntityRecord, DiscoveredPoolParams, DiscoveryBlockOutcome, DiscoveryBlockUndo,
    DiscoveryStateSnapshot, FactoryWatchRecord, InitialLiquidity, MAX_UNKNOWN_PROBES_PER_BLOCK,
    RejectedContractRecord, SelectorFingerprint, UniversalDiscoveryEngine, bytecode_keccak256,
    compute_entity_key, scan_bytecode_selectors,
};
pub use engine::{ExExIndexerConfig, ExExIndexerEngine, IndexerStepOutcome};
pub use error::{ExExIndexerError, ExExIndexerWarning};
pub use extract::{
    APPROVE_TOPIC0, BlockExtractionResult, Ch3TxMeta, Channel1LogKind, Channel1Signal,
    Channel2Signal, Channel3Candidate, Channel3TraceResult, Channel3TriggerReason,
    CreatedContractSignal, ExtractionWatchSets, MAX_CH3_PER_BUCKET, MAX_CH3_TXS_PER_BLOCK,
    ProxySlotMutation, ProxySlotMutationKind, ThreeChannelExtractor, WATCH_BEACON, WATCH_BRIDGE,
    WATCH_CUSTODY, WATCH_MORPHO_SINGLETON, WATCH_ORACLE, WATCH_POOL, WATCH_PROTOCOL_OR_PROXY,
    WATCH_SINGLETON, WATCH_UNITROLLER, channel3_replay_prefix_end, diff_may_expand_watch_sets,
};
pub use materialize::{
    CROSS_VERIFY_INTERVAL_BLOCKS, DecodedBalancerV3Balance, DecodedClmmSlot0, DecodedClmmTick,
    DecodedErc4626State, DecodedMorphoMarket, DecodedSolidlyV2Reserves, DecodedUniV2Reserves,
    DecodedUniV4Slot0, ERC4626_PROBE_RECEIVER, MaterializedValue, PoolSnapshotMutator,
    SOLIDLY_V2_RESERVE0_SLOT, SOLIDLY_V2_RESERVE1_SLOT, SOLIDLY_V2_TIMESTAMP_SLOT,
    SlotDecoderBinding, SlotDecoderRegistry, SlotLayoutKind, UniV4PoolSlots, build_pool_addr_index,
    decode_balancer_v3_packed_balance, decode_cctp_used_nonce, decode_clmm_tick_words,
    decode_lb_active_id, decode_lb_bin_reserves, decode_morpho_blue_market,
    decode_slipstream_slot0, decode_solidly_v2_reserves, decode_univ2_slot8, decode_univ3_slot0,
    decode_univ4_slot0, encode_univ2_slot8, encode_univ3_slot0, find_pool_by_address,
    mapping_slot_address, mapping_slot_b256, mapping_slot_i16, mapping_slot_i32, mapping_slot_u256,
    slot_add,
};
pub use protocols::{
    LendingMarketState, OracleFeedState, ProtocolBlockOutcome, ProtocolBlockUndo,
    ProtocolIndexerStateSnapshot, ProtocolRiskThresholds, ProtocolStateIndexer,
    ProtocolStateSnapshot, StakingGaugeState, TimelockOperationState, VaultProtocolState,
    compute_deviation_bps_u256, compute_share_price_wad,
};
pub use publisher::{
    DEFAULT_RETAINED_GENERATIONS, DEFAULT_WATCHLIST_CHANNEL_CAPACITY, IndexerSubscriberReceiver,
    IndexerUdsServer, PoolValidationState, PublishedSnapshot, SnapshotDiskPolicy,
    SnapshotPublicationOutcome, SnapshotPublisher, SnapshotPublisherConfig, StagedPublication,
    verify_and_read_pool_snapshot,
};
pub use wal::{
    DEFAULT_EXEX_UNDO_DEPTH, DEFAULT_GROUP_COMMIT_BLOCKS, ExExSubsystemStateSnapshot, ExExUndoWal,
    FinishedHeightBarrier, PoolBlockUndoRecord, WalBlockCommitInput, WalBlockRevertEntry,
    WalDurabilityPolicy, WalRevertBundle, WalRevertPlan, block_header_to_snapshot_header,
    snapshot_header_to_block_header,
};
