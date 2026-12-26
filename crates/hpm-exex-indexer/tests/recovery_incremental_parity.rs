//! Regression & parity tests for in-place WAL replay + incremental invariant validation during
//! `ExExIndexerEngine::open` warm restart recovery.

#![expect(
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    reason = "integration test harness constructing deterministic multi-family ExEx WAL fixtures"
)]

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{BlockRef, Chain};
use hpm_exex_indexer::{
    BridgeBlockUndo, DiscoveryBlockUndo, ExExIndexerConfig, ExExIndexerEngine, ExExIndexerError,
    ExExUndoWal, PoolBlockUndoRecord, ProtocolBlockUndo, WalBlockCommitInput,
};
use hpm_indexer::{AeroV2AuxDelta, Erc4626AuxDelta, ReversibleAuxiliaryDelta};
use hpm_pool_state::{
    AddressBytes, AeroV2SoA, B256Bytes, BlockHeaderRecord, ClmmDelta, ClmmSoA, CustodyKind,
    Erc4626EdgeSoA, HookPolicy, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId, PoolKindTag,
    PoolLocator, PoolSnapshot, PoolSnapshotHeader, RangeU32, ReversibleBlockDelta,
    SolidlyCurveKind, TickPageStore, TickWordCoverage, TokenFlags, TokenId, TokenMeta, U256Bytes,
    UniV2Delta, UniV2SoA, UniV4PoolKey, UniV4SoA, VaultPauseState, apply_forward_delta,
};
use rkyv::rancor::Error as RkyvError;
use tempfile::TempDir;

fn synth_addr(seed: u32) -> Address {
    let mut raw = [0u8; 20];
    raw[0] = 0x44;
    raw[16..20].copy_from_slice(&seed.to_be_bytes());
    Address::from(raw)
}

fn block_hash_for(block: u64) -> B256 {
    let mut raw = [0u8; 32];
    raw[0] = 0xC4;
    raw[24..32].copy_from_slice(&block.to_be_bytes());
    B256::from(raw)
}

fn state_root_for(block: u64) -> B256 {
    let mut raw = [0u8; 32];
    raw[0] = 0xD4;
    raw[24..32].copy_from_slice(&block.to_be_bytes());
    B256::from(raw)
}

fn next_token_pair(
    token_pairs: &mut Vec<[TokenId; 2]>,
    pid: u32,
    num_tokens: usize,
) -> [TokenId; 2] {
    let t0 = usize::try_from(pid).unwrap_or(0) % num_tokens;
    let t1 = t0.saturating_add(1) % num_tokens;
    let pair = [
        TokenId(u32::try_from(t0).unwrap_or(0)),
        TokenId(u32::try_from(t1).unwrap_or(1)),
    ];
    token_pairs.push(pair);
    pair
}

fn populate_clmm(
    table: &mut ClmmSoA,
    tag: PoolKindTag,
    count: usize,
    seed_base: u32,
    flags: PoolFlags,
    num_tokens: usize,
    locators: &mut Vec<PoolLocator>,
    token_pairs: &mut Vec<[TokenId; 2]>,
    next_pid: &mut u32,
) {
    for i in 0..count {
        let row = u32::try_from(i).unwrap_or(0);
        locators.push(PoolLocator {
            protocol_tag: tag,
            flags,
            row_index: row,
        });
        let _ = next_token_pair(token_pairs, *next_pid, num_tokens);
        table.pool_ids.push(PoolId(*next_pid));
        table.addresses.push(AddressBytes::from(synth_addr(
            seed_base.saturating_add(row),
        )));
        table
            .sqrt_price_x96
            .push(U256Bytes::from(U256::from(1u128 << 96)));
        table.tick.push(0);
        table
            .liquidity
            .push(5_000_000u128.saturating_add(u128::from(row)));
        table.fee_ppm.push(3_000);
        table.tick_spacing.push(60);
        table.tick_page_range.push(RangeU32 { start: 0, len: 0 });
        table.hydrated_word_bounds.push(TickWordCoverage::None);
        *next_pid = next_pid.saturating_add(1);
    }
    table.ticks = TickPageStore::default();
}

fn build_multi_family_snapshot(
    chain: Chain,
    block_number: u64,
    num_v2: usize,
    num_v3: usize,
    num_aero_cl: usize,
    num_v4: usize,
    num_aero_v2: usize,
    num_erc4626: usize,
) -> PoolSnapshot {
    let total_pools = num_v2
        .saturating_add(num_v3)
        .saturating_add(num_aero_cl)
        .saturating_add(num_v4)
        .saturating_add(num_aero_v2)
        .saturating_add(num_erc4626);
    let num_tokens = total_pools.clamp(4, 256);

    let header = PoolSnapshotHeader::from_block_ref(BlockRef {
        chain,
        number: block_number,
        hash: block_hash_for(block_number),
        parent_hash: if block_number > 0 {
            block_hash_for(block_number.saturating_sub(1))
        } else {
            B256::ZERO
        },
        state_root: state_root_for(block_number),
        timestamp: 1_750_000_000u64.saturating_add(block_number.saturating_mul(2)),
    });

    let tokens: Vec<TokenMeta> = (0..num_tokens)
        .map(|i| TokenMeta {
            address: AddressBytes::from(synth_addr(
                u32::try_from(i).unwrap_or(0).saturating_add(1),
            )),
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 0,
        })
        .collect();

    let flags =
        PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
    let mut locators = Vec::with_capacity(total_pools);
    let mut token_pairs: Vec<[TokenId; 2]> = Vec::with_capacity(total_pools);

    let mut uni_v2 = UniV2SoA::default();
    let mut uni_v3 = ClmmSoA::default();
    let mut aero_cl = ClmmSoA::default();
    let mut uni_v4 = UniV4SoA::default();
    let mut aero_v2 = AeroV2SoA::default();
    let mut erc4626 = Erc4626EdgeSoA::default();

    let mut next_pid: u32 = 0;

    for i in 0..num_v2 {
        let row = u32::try_from(i).unwrap_or(0);
        locators.push(PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags,
            row_index: row,
        });
        let _ = next_token_pair(&mut token_pairs, next_pid, num_tokens);
        uni_v2.pool_ids.push(PoolId(next_pid));
        uni_v2.addresses.push(AddressBytes::from(synth_addr(
            10_000u32.saturating_add(row),
        )));
        uni_v2
            .reserve0
            .push(1_000_000u128.saturating_add(u128::from(row)));
        uni_v2
            .reserve1
            .push(2_000_000u128.saturating_add(u128::from(row)));
        uni_v2.fee_bps.push(30);
        uni_v2.gas_overhead.push(105_000);
        next_pid = next_pid.saturating_add(1);
    }

    populate_clmm(
        &mut uni_v3,
        PoolKindTag::UniV3,
        num_v3,
        40_000,
        flags,
        num_tokens,
        &mut locators,
        &mut token_pairs,
        &mut next_pid,
    );
    populate_clmm(
        &mut aero_cl,
        PoolKindTag::AeroCl,
        num_aero_cl,
        70_000,
        flags,
        num_tokens,
        &mut locators,
        &mut token_pairs,
        &mut next_pid,
    );

    for i in 0..num_v4 {
        let row = u32::try_from(i).unwrap_or(0);
        locators.push(PoolLocator {
            protocol_tag: PoolKindTag::UniV4,
            flags,
            row_index: row,
        });
        let pair = next_token_pair(&mut token_pairs, next_pid, num_tokens);
        uni_v4.clmm.pool_ids.push(PoolId(next_pid));
        uni_v4.clmm.addresses.push(AddressBytes::from(synth_addr(
            100_000u32.saturating_add(row),
        )));
        uni_v4
            .clmm
            .sqrt_price_x96
            .push(U256Bytes::from(U256::from(1u128 << 96)));
        uni_v4.clmm.tick.push(0);
        uni_v4
            .clmm
            .liquidity
            .push(7_000_000u128.saturating_add(u128::from(row)));
        uni_v4.clmm.fee_ppm.push(500);
        uni_v4.clmm.tick_spacing.push(10);
        uni_v4
            .clmm
            .tick_page_range
            .push(RangeU32 { start: 0, len: 0 });
        uni_v4
            .clmm
            .hydrated_word_bounds
            .push(TickWordCoverage::None);
        let tok0 = tokens
            .get(usize::try_from(pair[0].0).unwrap_or(0))
            .map_or_default(|t| t.address);
        let tok1 = tokens
            .get(usize::try_from(pair[1].0).unwrap_or(0))
            .map_or_default(|t| t.address);
        uni_v4.pool_keys.push(UniV4PoolKey {
            currency0: tok0,
            currency1: tok1,
            fee: 500,
            tick_spacing: 10,
            hooks: AddressBytes::default(),
        });
        uni_v4.hook_policy.push(HookPolicy::Hookless);
        next_pid = next_pid.saturating_add(1);
    }

    for i in 0..num_aero_v2 {
        let row = u32::try_from(i).unwrap_or(0);
        locators.push(PoolLocator {
            protocol_tag: PoolKindTag::AeroV2,
            flags,
            row_index: row,
        });
        let _ = next_token_pair(&mut token_pairs, next_pid, num_tokens);
        aero_v2.pool_ids.push(PoolId(next_pid));
        aero_v2.addresses.push(AddressBytes::from(synth_addr(
            130_000u32.saturating_add(row),
        )));
        aero_v2.curve_kind.push(SolidlyCurveKind::Volatile);
        aero_v2.reserve0.push(U256Bytes::from(U256::from(
            3_000_000u64.saturating_add(u64::from(row)),
        )));
        aero_v2.reserve1.push(U256Bytes::from(U256::from(
            4_000_000u64.saturating_add(u64::from(row)),
        )));
        aero_v2
            .dec0_scale
            .push(U256Bytes::from(U256::from(1_000_000_000_000_000_000u128)));
        aero_v2
            .dec1_scale
            .push(U256Bytes::from(U256::from(1_000_000_000_000_000_000u128)));
        aero_v2.fee_ppm.push(500);
        next_pid = next_pid.saturating_add(1);
    }

    for i in 0..num_erc4626 {
        let row = u32::try_from(i).unwrap_or(0);
        locators.push(PoolLocator {
            protocol_tag: PoolKindTag::Erc4626,
            flags,
            row_index: row,
        });
        let pair = next_token_pair(&mut token_pairs, next_pid, num_tokens);
        erc4626.pool_ids.push(PoolId(next_pid));
        erc4626.vault_addresses.push(AddressBytes::from(synth_addr(
            160_000u32.saturating_add(row),
        )));
        erc4626.asset_token.push(pair[0]);
        erc4626.share_token.push(pair[1]);
        erc4626.total_assets.push(U256Bytes::from(U256::from(
            9_000_000u64.saturating_add(u64::from(row)),
        )));
        erc4626.total_supply.push(U256Bytes::from(U256::from(
            9_000_000u64.saturating_add(u64::from(row)),
        )));
        erc4626.max_deposit.push(U256Bytes::from(U256::MAX));
        erc4626.max_redeem.push(U256Bytes::from(U256::MAX));
        erc4626.entry_fee_bps.push(0);
        erc4626.exit_fee_bps.push(0);
        erc4626.pause_state.push(VaultPauseState::Active);
        next_pid = next_pid.saturating_add(1);
    }

    let pair_slices: Vec<&[TokenId]> = token_pairs.iter().map(<[TokenId; 2]>::as_slice).collect();
    let csr = PoolGraphCsr::build(
        u32::try_from(num_tokens).unwrap_or(0),
        &pair_slices,
        locators,
    )
    .expect("build csr");
    let bitmaps = PoolBitmaps::from_csr(&csr);
    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
    snap.uni_v2 = uni_v2;
    snap.uni_v3 = uni_v3;
    snap.aero_cl = aero_cl;
    snap.uni_v4 = uni_v4;
    snap.aero_v2 = aero_v2;
    snap.erc4626 = erc4626;
    snap.validate_invariants().expect("valid snapshot");
    snap
}

fn build_wal_sequence(
    base: &PoolSnapshot,
    num_blocks: u64,
) -> (Vec<(BlockHeaderRecord, PoolBlockUndoRecord)>, PoolSnapshot) {
    let mut expected = base.clone();
    let mut entries = Vec::with_capacity(usize::try_from(num_blocks).unwrap_or(0));

    for step in 1..=num_blocks {
        let prev_header = expected.header;
        let blk = base.header.block_number.saturating_add(step);
        let parent_hash = prev_header.block_hash;
        let hash = B256Bytes::from(block_hash_for(blk));
        let state_root = B256Bytes::from(state_root_for(blk));
        let timestamp = 1_750_000_000u64.saturating_add(blk.saturating_mul(2));

        let mut uni_v2_deltas = Vec::new();
        if !expected.uni_v2.reserve0.is_empty() {
            let row = usize::try_from(step.saturating_sub(1)).unwrap_or(0)
                % expected.uni_v2.reserve0.len();
            let p0 = expected.uni_v2.reserve0.get(row).copied().unwrap_or(0);
            let p1 = expected.uni_v2.reserve1.get(row).copied().unwrap_or(0);
            uni_v2_deltas.push(UniV2Delta {
                row_index: u32::try_from(row).unwrap_or(0),
                prev_reserve0: p0,
                prev_reserve1: p1,
                next_reserve0: p0.saturating_add(500),
                next_reserve1: p1.saturating_sub(250),
            });
        }

        let mut clmm_deltas = Vec::new();
        for (tag, table) in [
            (PoolKindTag::UniV3, &expected.uni_v3),
            (PoolKindTag::AeroCl, &expected.aero_cl),
            (PoolKindTag::UniV4, &expected.uni_v4.clmm),
        ] {
            if !table.liquidity.is_empty() {
                let row =
                    usize::try_from(step.saturating_sub(1)).unwrap_or(0) % table.liquidity.len();
                let prev_sp = table.sqrt_price_x96.get(row).copied().unwrap_or_default();
                let prev_tick = table.tick.get(row).copied().unwrap_or(0);
                let prev_liq = table.liquidity.get(row).copied().unwrap_or(0);
                clmm_deltas.push(ClmmDelta {
                    protocol: tag,
                    row_index: u32::try_from(row).unwrap_or(0),
                    prev_sqrt_price_x96: prev_sp,
                    prev_tick,
                    prev_liquidity: prev_liq,
                    next_sqrt_price_x96: U256Bytes::from(
                        prev_sp.to_u256().saturating_add(U256::from(13u64)),
                    ),
                    next_tick: prev_tick.saturating_add(1),
                    next_liquidity: prev_liq.saturating_add(41),
                });
            }
        }

        let mut aero_v2_deltas = Vec::new();
        if !expected.aero_v2.reserve0.is_empty() {
            let row = usize::try_from(step.saturating_sub(1)).unwrap_or(0)
                % expected.aero_v2.reserve0.len();
            let p0 = expected
                .aero_v2
                .reserve0
                .get(row)
                .copied()
                .unwrap_or_default();
            let p1 = expected
                .aero_v2
                .reserve1
                .get(row)
                .copied()
                .unwrap_or_default();
            aero_v2_deltas.push(AeroV2AuxDelta {
                row_index: u32::try_from(row).unwrap_or(0),
                prev_reserve0: p0,
                prev_reserve1: p1,
                next_reserve0: U256Bytes::from(p0.to_u256().saturating_add(U256::from(199u64))),
                next_reserve1: U256Bytes::from(p1.to_u256().saturating_sub(U256::from(88u64))),
            });
        }

        let mut erc4626_deltas = Vec::new();
        if !expected.erc4626.total_assets.is_empty() {
            let row = usize::try_from(step.saturating_sub(1)).unwrap_or(0)
                % expected.erc4626.total_assets.len();
            let pa = expected
                .erc4626
                .total_assets
                .get(row)
                .copied()
                .unwrap_or_default();
            let ps = expected
                .erc4626
                .total_supply
                .get(row)
                .copied()
                .unwrap_or_default();
            let max_dep = expected
                .erc4626
                .max_deposit
                .get(row)
                .copied()
                .unwrap_or_default();
            let max_red = expected
                .erc4626
                .max_redeem
                .get(row)
                .copied()
                .unwrap_or_default();
            erc4626_deltas.push(Erc4626AuxDelta {
                row_index: u32::try_from(row).unwrap_or(0),
                prev_total_assets: pa,
                prev_total_supply: ps,
                prev_max_deposit: max_dep,
                prev_max_redeem: max_red,
                next_total_assets: U256Bytes::from(pa.to_u256().saturating_add(U256::from(310u64))),
                next_total_supply: U256Bytes::from(ps.to_u256().saturating_add(U256::from(300u64))),
                next_max_deposit: max_dep,
                next_max_redeem: max_red,
            });
        }

        let hdr = BlockHeaderRecord {
            block_number: blk,
            block_hash: hash,
            parent_hash,
            state_root,
            timestamp,
            base_fee_per_gas: 1_000_000_000,
        };
        let block_delta = ReversibleBlockDelta {
            block_number: blk,
            block_hash: hash,
            parent_hash,
            uni_v2_deltas,
            clmm_deltas,
        };
        let aux = ReversibleAuxiliaryDelta {
            block_number: blk,
            block_hash: hash,
            aero_v2_deltas,
            erc4626_deltas,
            clmm_tick_net_deltas: Vec::new(),
            curve_ng_deltas: Vec::new(),
            balancer_deltas: Vec::new(),
            pendle_deltas: Vec::new(),
            extended_pool_deltas: Vec::new(),
            structural_swap: None,
        };
        let aux_delta_rkyv = rkyv::to_bytes::<RkyvError>(&aux)
            .expect("encode aux")
            .to_vec();

        apply_forward_delta(&mut expected, &block_delta).expect("ref apply_forward_delta");
        for d in &aux.aero_v2_deltas {
            let row = usize::try_from(d.row_index).expect("row");
            if let Some(slot) = expected.aero_v2.reserve0.get_mut(row) {
                *slot = d.next_reserve0;
            }
            if let Some(slot) = expected.aero_v2.reserve1.get_mut(row) {
                *slot = d.next_reserve1;
            }
        }
        for d in &aux.erc4626_deltas {
            let row = usize::try_from(d.row_index).expect("row");
            if let Some(slot) = expected.erc4626.total_assets.get_mut(row) {
                *slot = d.next_total_assets;
            }
            if let Some(slot) = expected.erc4626.total_supply.get_mut(row) {
                *slot = d.next_total_supply;
            }
        }
        expected.header.block_number = hdr.block_number;
        expected.header.block_hash = hdr.block_hash;
        expected.header.parent_hash = hdr.parent_hash;
        expected.header.state_root = hdr.state_root;
        expected.header.timestamp = hdr.timestamp;

        entries.push((
            hdr,
            PoolBlockUndoRecord {
                block_delta,
                aux_delta_rkyv,
                prev_header,
                pre_block_snapshot_rkyv: None,
            },
        ));
    }

    expected.validate_invariants().expect("valid expected");
    (entries, expected)
}

fn prepare_warm_restart_dir(
    chain: Chain,
    base: &PoolSnapshot,
    entries: &[(BlockHeaderRecord, PoolBlockUndoRecord)],
) -> (TempDir, ExExIndexerConfig) {
    let dir = TempDir::new().expect("tempdir");
    let mut cfg = ExExIndexerConfig::new(chain, dir.path());
    cfg.cross_verify_interval_blocks = 0;

    // Step 1: Initialize genesis snapshot + WAL at base block.
    let engine = ExExIndexerEngine::open(cfg.clone(), base.clone(), None).expect("open genesis");
    let base_rkyv_file = engine.checkpoint().rkyv_snapshot_file.clone();
    drop(engine);

    // Step 2: Commit WAL deltas ahead of the cadenced on-disk .rkyv file (keeping
    // `rkyv_snapshot_file` pinned to `base_rkyv_file`).
    let wal = ExExUndoWal::open(&cfg.wal_path).expect("open wal");
    let empty_disc = DiscoveryBlockUndo::default();
    let empty_bridge = BridgeBlockUndo::default();
    let empty_proto = ProtocolBlockUndo::default();
    for (hdr, pool_undo) in entries {
        let input = WalBlockCommitInput {
            chain,
            header: *hdr,
            pool_undo,
            discovery_undo: &empty_disc,
            bridge_undo: &empty_bridge,
            protocol_undo: &empty_proto,
            rkyv_snapshot_file: &base_rkyv_file,
            watchlist_revision: 0,
        };
        let _ = wal
            .commit_block_with_policy(&input)
            .expect("commit wal entry");
    }
    drop(wal);

    (dir, cfg)
}

#[test]
fn warm_restart_multi_family_wal_replay_matches_reference_blake3() {
    let chain = Chain::Base;
    let base = build_multi_family_snapshot(chain, 500, 64, 64, 32, 32, 32, 16);
    let (entries, expected) = build_wal_sequence(&base, 25);

    let (_dir, cfg) = prepare_warm_restart_dir(chain, &base, &entries);
    let reopened = ExExIndexerEngine::open(cfg, base, None).expect("warm restart open");
    assert_eq!(reopened.checkpoint().block_number, 525);
    assert_eq!(reopened.checkpoint().block_hash, expected.header.block_hash);

    let expected_bytes = expected.to_rkyv_bytes().expect("expected rkyv");
    let actual_bytes = reopened
        .working_pools()
        .to_rkyv_bytes()
        .expect("actual rkyv");
    assert_eq!(
        blake3::hash(actual_bytes.as_slice()),
        blake3::hash(expected_bytes.as_slice()),
        "recovered ExEx snapshot .rkyv BLAKE3 must match sequential reference bit-for-bit"
    );
    reopened
        .working_pools()
        .validate_invariants()
        .expect("full invariants must hold on recovered snapshot");
}

#[test]
fn warm_restart_recovery_fails_closed_on_corrupt_deltas_and_oob_rows() {
    let chain = Chain::Base;
    let base = build_multi_family_snapshot(chain, 800, 4, 4, 2, 2, 2, 2);

    let make_corrupt_case = |block_delta: ReversibleBlockDelta| {
        let blk = block_delta.block_number;
        let hdr = BlockHeaderRecord {
            block_number: blk,
            block_hash: block_delta.block_hash,
            parent_hash: block_delta.parent_hash,
            state_root: B256Bytes::from(state_root_for(blk)),
            timestamp: 1_750_001_602,
            base_fee_per_gas: 1_000_000_000,
        };
        let aux = ReversibleAuxiliaryDelta {
            block_number: blk,
            block_hash: block_delta.block_hash,
            aero_v2_deltas: Vec::new(),
            erc4626_deltas: Vec::new(),
            clmm_tick_net_deltas: Vec::new(),
            curve_ng_deltas: Vec::new(),
            balancer_deltas: Vec::new(),
            pendle_deltas: Vec::new(),
            extended_pool_deltas: Vec::new(),
            structural_swap: None,
        };
        let undo = PoolBlockUndoRecord {
            block_delta,
            aux_delta_rkyv: rkyv::to_bytes::<RkyvError>(&aux).expect("aux").to_vec(),
            prev_header: base.header,
            pre_block_snapshot_rkyv: None,
        };
        prepare_warm_restart_dir(chain, &base, &[(hdr, undo)])
    };

    let h801 = B256Bytes::from(block_hash_for(801));

    // 1. UniV2 prev_reserve mismatch -> WalOrCheckpointCorrupt
    let (_d1, cfg1) = make_corrupt_case(ReversibleBlockDelta {
        block_number: 801,
        block_hash: h801,
        parent_hash: base.header.block_hash,
        uni_v2_deltas: vec![UniV2Delta {
            row_index: 0,
            prev_reserve0: 999_999_999,
            prev_reserve1: 2_000_000,
            next_reserve0: 1_000_500,
            next_reserve1: 1_999_500,
        }],
        clmm_deltas: Vec::new(),
    });
    let err1 = ExExIndexerEngine::open(cfg1, base.clone(), None)
        .expect_err("UniV2 pre-value mismatch must fail closed");
    assert!(
        matches!(err1, ExExIndexerError::WalOrCheckpointCorrupt(_)),
        "expected WalOrCheckpointCorrupt, got {err1:?}"
    );

    // 2. CLMM OOB row -> PoolSnapshotV8InvariantViolation
    let (_d2, cfg2) = make_corrupt_case(ReversibleBlockDelta {
        block_number: 801,
        block_hash: h801,
        parent_hash: base.header.block_hash,
        uni_v2_deltas: Vec::new(),
        clmm_deltas: vec![ClmmDelta {
            protocol: PoolKindTag::UniV3,
            row_index: 999,
            prev_sqrt_price_x96: U256Bytes::default(),
            prev_tick: 0,
            prev_liquidity: 0,
            next_sqrt_price_x96: U256Bytes::default(),
            next_tick: 1,
            next_liquidity: 1,
        }],
    });
    let err2 = ExExIndexerEngine::open(cfg2, base.clone(), None)
        .expect_err("OOB CLMM row must fail closed");
    assert!(
        matches!(err2, ExExIndexerError::PoolSnapshotV8InvariantViolation(_)),
        "expected PoolSnapshotV8InvariantViolation, got {err2:?}"
    );

    // 3. Non-CLMM protocol tag in ClmmDelta -> PoolSnapshotV8InvariantViolation
    let (_d3, cfg3) = make_corrupt_case(ReversibleBlockDelta {
        block_number: 801,
        block_hash: h801,
        parent_hash: base.header.block_hash,
        uni_v2_deltas: Vec::new(),
        clmm_deltas: vec![ClmmDelta {
            protocol: PoolKindTag::UniV2,
            row_index: 0,
            prev_sqrt_price_x96: U256Bytes::default(),
            prev_tick: 0,
            prev_liquidity: 0,
            next_sqrt_price_x96: U256Bytes::default(),
            next_tick: 1,
            next_liquidity: 1,
        }],
    });
    let err3 = ExExIndexerEngine::open(cfg3, base, None)
        .expect_err("non-CLMM protocol in ClmmDelta must fail closed");
    assert!(
        matches!(err3, ExExIndexerError::PoolSnapshotV8InvariantViolation(_)),
        "expected PoolSnapshotV8InvariantViolation, got {err3:?}"
    );
}
