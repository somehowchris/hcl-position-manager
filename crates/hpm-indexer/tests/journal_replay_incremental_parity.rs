//! Regression & parity tests for incremental in-place journal replay in `IndexerStore`.

#![expect(
    clippy::expect_used,
    clippy::too_many_lines,
    reason = "integration test harness constructing deterministic multi-family PoolSnapshot fixtures"
)]

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{BlockRef, Chain};
use hpm_indexer::{
    AeroV2AuxDelta, Erc4626AuxDelta, IndexerError, IndexerStore, ReversibleAuxiliaryDelta,
    StructuralSnapshotSwap,
};
use hpm_pool_state::{
    AddressBytes, AeroV2SoA, B256Bytes, BlockHeaderRecord, ClmmDelta, ClmmSoA, CustodyKind,
    Erc4626EdgeSoA, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId, PoolKindTag, PoolLocator,
    PoolSnapshot, PoolSnapshotHeader, PoolStateError, RangeU32, ReversibleBlockDelta,
    SolidlyCurveKind, TickPageStore, TickWordCoverage, TokenFlags, TokenId, TokenMeta, U256Bytes,
    UniV2Delta, UniV2SoA, VaultPauseState, apply_forward_delta,
};
use tempfile::TempDir;

fn synth_addr(seed: u32) -> Address {
    let mut raw = [0u8; 20];
    raw[0] = 0x55;
    raw[16..20].copy_from_slice(&seed.to_be_bytes());
    Address::from(raw)
}

fn block_hash_for(block: u64) -> B256 {
    let mut raw = [0u8; 32];
    raw[0] = 0xB3;
    raw[24..32].copy_from_slice(&block.to_be_bytes());
    B256::from(raw)
}

fn state_root_for(block: u64) -> B256 {
    let mut raw = [0u8; 32];
    raw[0] = 0xE7;
    raw[24..32].copy_from_slice(&block.to_be_bytes());
    B256::from(raw)
}

/// Builds a valid multi-family `PoolSnapshot` with `num_v2` `UniV2` pools, `num_v3` `UniV3` pools,
/// `num_aero_v2` `AeroV2` pools, and `num_erc4626` ERC-4626 vaults.
fn build_multi_family_snapshot(
    chain: Chain,
    block_number: u64,
    num_v2: usize,
    num_v3: usize,
    num_aero_v2: usize,
    num_erc4626: usize,
) -> PoolSnapshot {
    let total_pools = num_v2
        .saturating_add(num_v3)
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
    let mut aero_v2 = AeroV2SoA::default();
    let mut erc4626 = Erc4626EdgeSoA::default();

    let mut next_pid: u32 = 0;
    let mut push_pair = |pid: u32| -> [TokenId; 2] {
        let t0 = usize::try_from(pid).unwrap_or(0) % num_tokens;
        let t1 = t0.saturating_add(1) % num_tokens;
        let pair = [
            TokenId(u32::try_from(t0).unwrap_or(0)),
            TokenId(u32::try_from(t1).unwrap_or(1)),
        ];
        token_pairs.push(pair);
        pair
    };

    for i in 0..num_v2 {
        let row = u32::try_from(i).unwrap_or(0);
        locators.push(PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags,
            row_index: row,
        });
        push_pair(next_pid);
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

    for i in 0..num_v3 {
        let row = u32::try_from(i).unwrap_or(0);
        locators.push(PoolLocator {
            protocol_tag: PoolKindTag::UniV3,
            flags,
            row_index: row,
        });
        push_pair(next_pid);
        uni_v3.pool_ids.push(PoolId(next_pid));
        uni_v3.addresses.push(AddressBytes::from(synth_addr(
            50_000u32.saturating_add(row),
        )));
        uni_v3
            .sqrt_price_x96
            .push(U256Bytes::from(U256::from(1u128 << 96)));
        uni_v3.tick.push(0);
        uni_v3
            .liquidity
            .push(5_000_000u128.saturating_add(u128::from(row)));
        uni_v3.fee_ppm.push(3_000);
        uni_v3.tick_spacing.push(60);
        uni_v3.tick_page_range.push(RangeU32 { start: 0, len: 0 });
        uni_v3.hydrated_word_bounds.push(TickWordCoverage::None);
        next_pid = next_pid.saturating_add(1);
    }
    uni_v3.ticks = TickPageStore::default();

    for i in 0..num_aero_v2 {
        let row = u32::try_from(i).unwrap_or(0);
        locators.push(PoolLocator {
            protocol_tag: PoolKindTag::AeroV2,
            flags,
            row_index: row,
        });
        push_pair(next_pid);
        aero_v2.pool_ids.push(PoolId(next_pid));
        aero_v2.addresses.push(AddressBytes::from(synth_addr(
            90_000u32.saturating_add(row),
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
        let pair = push_pair(next_pid);
        erc4626.pool_ids.push(PoolId(next_pid));
        erc4626.vault_addresses.push(AddressBytes::from(synth_addr(
            130_000u32.saturating_add(row),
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
    snap.aero_v2 = aero_v2;
    snap.erc4626 = erc4626;
    snap.validate_invariants()
        .expect("valid multi-family snapshot");
    snap
}

fn generate_reserve_journal_blocks(
    base: &PoolSnapshot,
    num_blocks: u64,
) -> (
    Vec<(
        BlockHeaderRecord,
        ReversibleBlockDelta,
        ReversibleAuxiliaryDelta,
    )>,
    PoolSnapshot,
) {
    let mut expected = base.clone();
    let mut out = Vec::with_capacity(usize::try_from(num_blocks).unwrap_or(0));

    for step in 1..=num_blocks {
        let blk = base.header.block_number.saturating_add(step);
        let parent_hash = expected.header.block_hash;
        let hash = B256Bytes::from(block_hash_for(blk));
        let state_root = B256Bytes::from(state_root_for(blk));
        let timestamp = 1_750_000_000u64.saturating_add(blk.saturating_mul(2));

        let mut uni_v2_deltas = Vec::new();
        if !expected.uni_v2.reserve0.is_empty() {
            let row_usize = usize::try_from(step.saturating_sub(1)).unwrap_or(0)
                % expected.uni_v2.reserve0.len();
            let prev_r0 = expected
                .uni_v2
                .reserve0
                .get(row_usize)
                .copied()
                .unwrap_or(0);
            let prev_r1 = expected
                .uni_v2
                .reserve1
                .get(row_usize)
                .copied()
                .unwrap_or(0);
            let next_r0 = prev_r0.saturating_add(1_250);
            let next_r1 = prev_r1.saturating_sub(420);
            uni_v2_deltas.push(UniV2Delta {
                row_index: u32::try_from(row_usize).unwrap_or(0),
                prev_reserve0: prev_r0,
                prev_reserve1: prev_r1,
                next_reserve0: next_r0,
                next_reserve1: next_r1,
            });
        }

        let mut clmm_deltas = Vec::new();
        if !expected.uni_v3.liquidity.is_empty() {
            let row_usize = usize::try_from(step.saturating_sub(1)).unwrap_or(0)
                % expected.uni_v3.liquidity.len();
            let prev_sp = expected
                .uni_v3
                .sqrt_price_x96
                .get(row_usize)
                .copied()
                .unwrap_or_default();
            let prev_tick = expected.uni_v3.tick.get(row_usize).copied().unwrap_or(0);
            let prev_liq = expected
                .uni_v3
                .liquidity
                .get(row_usize)
                .copied()
                .unwrap_or(0);
            let next_sp = U256Bytes::from(prev_sp.to_u256().saturating_add(U256::from(17u64)));
            let next_tick = prev_tick.saturating_add(1);
            let next_liq = prev_liq.saturating_add(77);
            clmm_deltas.push(ClmmDelta {
                protocol: PoolKindTag::UniV3,
                row_index: u32::try_from(row_usize).unwrap_or(0),
                prev_sqrt_price_x96: prev_sp,
                prev_tick,
                prev_liquidity: prev_liq,
                next_sqrt_price_x96: next_sp,
                next_tick,
                next_liquidity: next_liq,
            });
        }

        let mut aero_v2_deltas = Vec::new();
        if !expected.aero_v2.reserve0.is_empty() {
            let row_usize = usize::try_from(step.saturating_sub(1)).unwrap_or(0)
                % expected.aero_v2.reserve0.len();
            let prev_r0 = expected
                .aero_v2
                .reserve0
                .get(row_usize)
                .copied()
                .unwrap_or_default();
            let prev_r1 = expected
                .aero_v2
                .reserve1
                .get(row_usize)
                .copied()
                .unwrap_or_default();
            let next_r0 = U256Bytes::from(prev_r0.to_u256().saturating_add(U256::from(333u64)));
            let next_r1 = U256Bytes::from(prev_r1.to_u256().saturating_sub(U256::from(111u64)));
            aero_v2_deltas.push(AeroV2AuxDelta {
                row_index: u32::try_from(row_usize).unwrap_or(0),
                prev_reserve0: prev_r0,
                prev_reserve1: prev_r1,
                next_reserve0: next_r0,
                next_reserve1: next_r1,
            });
        }

        let mut erc4626_deltas = Vec::new();
        if !expected.erc4626.total_assets.is_empty() {
            let row_usize = usize::try_from(step.saturating_sub(1)).unwrap_or(0)
                % expected.erc4626.total_assets.len();
            let prev_a = expected
                .erc4626
                .total_assets
                .get(row_usize)
                .copied()
                .unwrap_or_default();
            let prev_s = expected
                .erc4626
                .total_supply
                .get(row_usize)
                .copied()
                .unwrap_or_default();
            let prev_max_deposit = expected
                .erc4626
                .max_deposit
                .get(row_usize)
                .copied()
                .unwrap_or_default();
            let prev_max_redeem = expected
                .erc4626
                .max_redeem
                .get(row_usize)
                .copied()
                .unwrap_or_default();
            let next_a = U256Bytes::from(prev_a.to_u256().saturating_add(U256::from(500u64)));
            let next_s = U256Bytes::from(prev_s.to_u256().saturating_add(U256::from(495u64)));
            erc4626_deltas.push(Erc4626AuxDelta {
                row_index: u32::try_from(row_usize).unwrap_or(0),
                prev_total_assets: prev_a,
                prev_total_supply: prev_s,
                prev_max_deposit,
                prev_max_redeem,
                next_total_assets: next_a,
                next_total_supply: next_s,
                next_max_deposit: prev_max_deposit,
                next_max_redeem: prev_max_redeem,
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
        let delta = ReversibleBlockDelta {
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

        // Apply onto reference `expected` using canonical `apply_forward_delta`.
        apply_forward_delta(&mut expected, &delta).expect("ref apply_forward_delta");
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

        out.push((hdr, delta, aux));
    }

    expected.validate_invariants().expect("valid expected");
    (out, expected)
}

fn seed_store_with_base(store: &IndexerStore, chain: Chain, base: &PoolSnapshot) {
    let hdr = BlockHeaderRecord {
        block_number: base.header.block_number,
        block_hash: base.header.block_hash,
        parent_hash: base.header.parent_hash,
        state_root: base.header.state_root,
        timestamp: base.header.timestamp,
        base_fee_per_gas: 1_000_000_000,
    };
    let delta = ReversibleBlockDelta {
        block_number: base.header.block_number,
        block_hash: base.header.block_hash,
        parent_hash: base.header.parent_hash,
        uni_v2_deltas: Vec::new(),
        clmm_deltas: Vec::new(),
    };
    let aux = ReversibleAuxiliaryDelta {
        block_number: base.header.block_number,
        block_hash: base.header.block_hash,
        aero_v2_deltas: Vec::new(),
        erc4626_deltas: Vec::new(),
        clmm_tick_net_deltas: Vec::new(),
        curve_ng_deltas: Vec::new(),
        balancer_deltas: Vec::new(),
        pendle_deltas: Vec::new(),
        extended_pool_deltas: Vec::new(),
        structural_swap: None,
    };
    store
        .append_block_delta_atomic(chain, hdr, &delta, &aux)
        .expect("seed base journal anchor");
    let _ = store
        .publish_snapshot(chain, base.clone())
        .expect("publish base");
}

#[test]
fn pure_reserve_journal_replay_matches_reference_rkyv_blake3_exactly() {
    let chain = Chain::Base;
    let base = build_multi_family_snapshot(chain, 1_000, 128, 128, 64, 32);
    let (blocks, expected) = generate_reserve_journal_blocks(&base, 40);

    let dir = TempDir::new().expect("tempdir");
    let store = IndexerStore::open(dir.path()).expect("open store");
    seed_store_with_base(&store, chain, &base);
    store
        .append_block_deltas_batch_atomic(chain, &blocks)
        .expect("append journal blocks");

    // Test both live `reconcile_snapshot_with_journal` and fresh crash-recovery `IndexerStore::open`.
    let reconciled = store
        .reconcile_snapshot_with_journal(chain)
        .expect("reconcile")
        .expect("snapshot present");
    let expected_bytes = expected.to_rkyv_bytes().expect("expected rkyv");
    let actual_bytes = reconciled.to_rkyv_bytes().expect("actual rkyv");
    assert_eq!(
        blake3::hash(actual_bytes.as_slice()),
        blake3::hash(expected_bytes.as_slice()),
        "reconcile_snapshot_with_journal must produce bit-exact .rkyv BLAKE3"
    );
    reconciled.validate_invariants().expect("valid reconciled");

    // Reopen from a directory where disk snapshot is still at block 1_000 while journal is at 1_040.
    let dir_restart = TempDir::new().expect("tempdir restart");
    {
        let s = IndexerStore::open(dir_restart.path()).expect("open");
        seed_store_with_base(&s, chain, &base);
        s.append_block_deltas_batch_atomic(chain, &blocks)
            .expect("append batch");
    }
    let reopened = IndexerStore::open(dir_restart.path()).expect("crash recovery open");
    let recovered = reopened.active_snapshot(chain).expect("recovered snapshot");
    let recovered_bytes = recovered.to_rkyv_bytes().expect("recovered rkyv");
    assert_eq!(
        blake3::hash(recovered_bytes.as_slice()),
        blake3::hash(expected_bytes.as_slice()),
        "IndexerStore::open crash recovery replay must produce bit-exact .rkyv BLAKE3"
    );
}

#[test]
fn mixed_pure_reserve_and_structural_swap_journal_replay_succeeds() {
    let chain = Chain::Base;
    let base = build_multi_family_snapshot(chain, 2_000, 16, 16, 8, 4);
    let (pre_blocks, mid_snap) = generate_reserve_journal_blocks(&base, 5);

    // Block 2_006: structural swap adding one more UniV2 pool.
    let swap_blk = 2_006u64;
    let mut post_swap = build_multi_family_snapshot(chain, swap_blk, 17, 16, 8, 4);
    post_swap.header.parent_hash = mid_snap.header.block_hash;
    let swap_hdr = BlockHeaderRecord {
        block_number: swap_blk,
        block_hash: post_swap.header.block_hash,
        parent_hash: mid_snap.header.block_hash,
        state_root: post_swap.header.state_root,
        timestamp: post_swap.header.timestamp,
        base_fee_per_gas: 1_000_000_000,
    };
    let swap_delta = ReversibleBlockDelta {
        block_number: swap_blk,
        block_hash: post_swap.header.block_hash,
        parent_hash: mid_snap.header.block_hash,
        uni_v2_deltas: Vec::new(),
        clmm_deltas: Vec::new(),
    };
    let swap_aux = ReversibleAuxiliaryDelta {
        block_number: swap_blk,
        block_hash: post_swap.header.block_hash,
        aero_v2_deltas: Vec::new(),
        erc4626_deltas: Vec::new(),
        clmm_tick_net_deltas: Vec::new(),
        curve_ng_deltas: Vec::new(),
        balancer_deltas: Vec::new(),
        pendle_deltas: Vec::new(),
        extended_pool_deltas: Vec::new(),
        structural_swap: Some(StructuralSnapshotSwap {
            pre_block_snapshot_rkyv: mid_snap.to_rkyv_bytes().expect("pre rkyv").to_vec(),
            post_block_snapshot_rkyv: post_swap.to_rkyv_bytes().expect("post rkyv").to_vec(),
        }),
    };

    let (post_blocks, expected_final) = generate_reserve_journal_blocks(&post_swap, 5);

    let mut all_blocks = pre_blocks;
    all_blocks.push((swap_hdr, swap_delta, swap_aux));
    all_blocks.extend(post_blocks);

    let dir = TempDir::new().expect("tempdir");
    let store = IndexerStore::open(dir.path()).expect("open");
    seed_store_with_base(&store, chain, &base);
    store
        .append_block_deltas_batch_atomic(chain, &all_blocks)
        .expect("append mixed batch");

    let reconciled = store
        .reconcile_snapshot_with_journal(chain)
        .expect("reconcile mixed")
        .expect("snapshot");
    assert_eq!(reconciled.header.block_number, 2_011);
    assert_eq!(reconciled.uni_v2.pool_ids.len(), 17);
    assert_eq!(
        blake3::hash(reconciled.to_rkyv_bytes().expect("got").as_slice()),
        blake3::hash(expected_final.to_rkyv_bytes().expect("exp").as_slice()),
        "mixed reserve + structural swap replay must match bit-for-bit"
    );
}

#[test]
fn in_place_journal_replay_fails_closed_on_pre_value_mismatch_and_oob_row() {
    let chain = Chain::Base;
    let base = build_multi_family_snapshot(chain, 3_000, 4, 4, 2, 2);

    // Case 1: UniV2 prev_reserve mismatch fails closed with JournalIntegrity.
    let dir1 = TempDir::new().expect("dir1");
    let s1 = IndexerStore::open(dir1.path()).expect("open s1");
    seed_store_with_base(&s1, chain, &base);
    let bad_hdr = BlockHeaderRecord {
        block_number: 3_001,
        block_hash: B256Bytes::from(block_hash_for(3_001)),
        parent_hash: base.header.block_hash,
        state_root: B256Bytes::from(state_root_for(3_001)),
        timestamp: 1_750_006_002,
        base_fee_per_gas: 1_000_000_000,
    };
    let bad_delta = ReversibleBlockDelta {
        block_number: 3_001,
        block_hash: bad_hdr.block_hash,
        parent_hash: bad_hdr.parent_hash,
        uni_v2_deltas: vec![UniV2Delta {
            row_index: 0,
            prev_reserve0: 999_999_999,
            prev_reserve1: 2_000_000,
            next_reserve0: 1_100_000,
            next_reserve1: 1_900_000,
        }],
        clmm_deltas: Vec::new(),
    };
    let empty_aux = ReversibleAuxiliaryDelta {
        block_number: 3_001,
        block_hash: bad_hdr.block_hash,
        aero_v2_deltas: Vec::new(),
        erc4626_deltas: Vec::new(),
        clmm_tick_net_deltas: Vec::new(),
        curve_ng_deltas: Vec::new(),
        balancer_deltas: Vec::new(),
        pendle_deltas: Vec::new(),
        extended_pool_deltas: Vec::new(),
        structural_swap: None,
    };
    s1.append_block_delta_atomic(chain, bad_hdr, &bad_delta, &empty_aux)
        .expect("append bad");
    let err = s1
        .reconcile_snapshot_with_journal(chain)
        .expect_err("prev_reserve mismatch must fail closed");
    assert!(
        matches!(
            err,
            IndexerError::PoolState(PoolStateError::JournalIntegrity(_))
        ),
        "expected JournalIntegrity, got {err:?}"
    );

    // Case 2: Out-of-bounds CLMM row fails closed with InvalidReference.
    let dir2 = TempDir::new().expect("dir2");
    let s2 = IndexerStore::open(dir2.path()).expect("open s2");
    seed_store_with_base(&s2, chain, &base);
    let oob_delta = ReversibleBlockDelta {
        block_number: 3_001,
        block_hash: bad_hdr.block_hash,
        parent_hash: bad_hdr.parent_hash,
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
    };
    s2.append_block_delta_atomic(chain, bad_hdr, &oob_delta, &empty_aux)
        .expect("append oob");
    let err2 = s2
        .reconcile_snapshot_with_journal(chain)
        .expect_err("OOB CLMM row must fail closed");
    assert!(
        matches!(
            err2,
            IndexerError::PoolState(PoolStateError::InvalidReference(_))
        ),
        "expected InvalidReference, got {err2:?}"
    );
}

#[test]
fn replay_existing_ticks_checks_prior_liquidity_before_publishing() {
    let chain = Chain::Base;
    let mut base = build_multi_family_snapshot(chain, 1_000, 0, 1, 0, 0);
    base.uni_v3
        .tick_page_range
        .first_mut()
        .expect("tick range")
        .len = 2;
    *base
        .uni_v3
        .hydrated_word_bounds
        .first_mut()
        .expect("word bounds") = TickWordCoverage::InclusiveWords(-1, 1);
    base.uni_v3.ticks.tick_idx = vec![120, 180];
    base.uni_v3.ticks.liquidity_net = vec![100, -100];
    base.uni_v3.ticks.liquidity_gross = vec![100, 100];
    let (mut blocks, mut expected) = generate_reserve_journal_blocks(&base, 3);
    // Mints above the current price append no primary pool delta.
    for ((_, delta, aux), prev) in blocks.iter_mut().zip([100_u16, 110, 120]) {
        delta.clmm_deltas.clear();
        for (tick_idx, sign) in [(120, 1_i128), (180, -1)] {
            aux.clmm_tick_net_deltas
                .push(hpm_indexer::ClmmTickNetAuxDelta {
                    protocol: PoolKindTag::UniV3,
                    pool_row_index: 0,
                    tick_idx,
                    prev_liquidity_net: sign * i128::from(prev),
                    prev_liquidity_gross: u128::from(prev),
                    next_liquidity_net: sign * i128::from(prev + 10),
                    next_liquidity_gross: u128::from(prev + 10),
                });
        }
    }
    expected.uni_v3.clone_from(&base.uni_v3);
    expected.uni_v3.ticks.liquidity_net = vec![130, -130];
    expected.uni_v3.ticks.liquidity_gross = vec![130, 130];
    let dir = TempDir::new().expect("tempdir");
    {
        let store = IndexerStore::open(dir.path()).expect("open");
        seed_store_with_base(&store, chain, &base);
        store
            .append_block_deltas_batch_atomic(chain, &blocks)
            .expect("journal");
    }
    let store = IndexerStore::open(dir.path()).expect("recover");
    let actual = store.active_snapshot(chain).expect("published snapshot");
    assert_eq!(
        actual.to_rkyv_bytes().expect("recovered").as_slice(),
        expected.to_rkyv_bytes().expect("reference").as_slice(),
        "all out-of-range mints must replay exactly"
    );

    blocks
        .get_mut(1)
        .expect("second block")
        .2
        .clmm_tick_net_deltas
        .last_mut()
        .expect("second tick")
        .prev_liquidity_gross = 100;
    let failed_dir = TempDir::new().expect("tempdir");
    let failed = IndexerStore::open(failed_dir.path()).expect("open");
    seed_store_with_base(&failed, chain, &base);
    failed
        .append_block_deltas_batch_atomic(chain, &blocks)
        .expect("journal");
    assert!(
        matches!(
            failed.reconcile_snapshot_with_journal(chain),
            Err(IndexerError::PoolState(PoolStateError::JournalIntegrity(message)))
                if message.contains("pre-value mismatch applying block 1002")
        ),
        "stale tick must fail during replay"
    );
    assert_eq!(
        failed.active_snapshot(chain).expect("base").header,
        base.header,
        "failed replay must preserve the original header"
    );
}
