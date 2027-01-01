use hpm_app_core::{DEFAULT_FROZEN_CLOCK_MS, LiveFleetRowInput, REDACTED_MASK};

use super::*;

fn hydrate(block: u64) -> AppCommand {
    // Equal amounts and repeated labels exercise ID tie-breaking after restores.
    let fleet_rows = [
        ("d", "WETH", "base"),
        ("b", "USDC", "base"),
        ("a", "WETH", "base"),
        ("c", "USDC", "arb"),
    ]
    .into_iter()
    .map(|(id, label, chain)| LiveFleetRowInput {
        id: id.into(),
        label: label.into(),
        chain: chain.into(),
        protocol: "lend".into(),
        firn_mark_raw: 100_000_000,
        ice_realizable_raw: i128::from(block) * 1_000_000,
        delta_24h_raw: 0,
        exit_gap_bps: if id == "d" { 300 } else { 50 },
        health_factor_bps: None,
        needs_attention: id == "a",
        attention_reason: None,
        tone: StatusTone::Lagoon,
    })
    .collect();
    AppCommand::HydrateLiveSnapshot(Box::new(LiveSnapshotPayload {
        server_now_unix_ms: DEFAULT_FROZEN_CLOCK_MS,
        chain_id: 8453,
        chain_label: "Base".into(),
        block_number: block,
        block_hash: format!("0x{block:064x}"),
        fleet_rows,
        sagas: Vec::new(),
    }))
}

fn fleet_app() -> HpmDesktopApp {
    let mut app = HpmDesktopApp::with_live_backend(
        TestHarnessConfig::fixture_default(),
        DEFAULT_API_BASE_URL.to_owned(),
        false,
    );
    let _ = app.dispatch_core(hydrate(10));
    let _ = app.update(DesktopMessage::Navigate(Route::Fleet));
    let _ = app.update(DesktopMessage::SelectFleetRow("d".into()));
    app
}

fn assert_synced(app: &HpmDesktopApp) {
    assert_eq!(&app.snapshot, app.core.lock().snapshot());
    let expected = project_fleet_gap_dots(
        app.visible_fleet_rows(),
        app.fleet_selected_row_id.as_deref(),
    );
    let cached = app
        .cached_fleet_gap_projection()
        .expect("current projection");
    assert_eq!(cached.dots, expected.dots);
    assert_eq!(cached.counts, expected.counts);
    assert_eq!(cached.selected_idx, expected.selected_idx);
}

fn search(app: &mut HpmDesktopApp, query: &str) {
    let (revision, mut revs) = {
        let core = app.core.lock();
        (core.revision(), core.snapshot().slice_revs)
    };
    let a11y = app.accesskit_bridge.revision();
    let _ = app.update(DesktopMessage::FleetSearchChanged(query.into()));
    revs.fleet_rev += 1;
    assert_eq!(app.last_dirty.mask, DirtySlices::FLEET);
    assert_eq!(app.snapshot.revision, revision + 1);
    assert_eq!(app.snapshot.slice_revs, revs);
    assert_eq!(app.snapshot.fleet.search_query, query);
    assert!(app.accesskit_bridge.revision() > a11y);
    assert_synced(app);
}

#[test]
fn unchanged_rows_and_gap_dots_survive_narrowing_widening_and_normalization() {
    let mut app = fleet_app();
    search(&mut app, "w");
    let rows = app.snapshot.fleet.rows.as_ptr();
    let dots = app.fleet_gap_dots.as_ptr();
    for query in ["we", "  WeTh  ", "weth", "WET", "et", "w", "w"] {
        search(&mut app, query);
        assert_eq!(app.snapshot.fleet.rows.as_ptr(), rows);
        assert_eq!(app.fleet_gap_dots.as_ptr(), dots);
    }
    let _ = app.update(DesktopMessage::FleetChainFilter(Some("BASE".into())));
    assert_synced(&app);
    assert_eq!(app.snapshot.fleet.rows.as_ptr(), rows);
    assert_eq!(app.fleet_gap_dots.as_ptr(), dots);
}

#[test]
fn clearing_a_broad_filter_matches_cold_sync_after_a_live_chain_change() {
    let mut warm = fleet_app();
    let mut cold = fleet_app();
    for app in [&mut warm, &mut cold] {
        search(app, "lend");
        let mut update = hydrate(11);
        if let AppCommand::HydrateLiveSnapshot(payload) = &mut update {
            for row in &mut payload.fleet_rows {
                row.chain = "new-chain".into();
            }
        }
        let _ = app.dispatch_core(update);
        assert_eq!(app.all_known_chains, ["arb", "base"]);
        app.hold_to_arm_confirm_step = true;
    }
    let rows = warm.snapshot.fleet.rows.as_ptr();
    cold.fleet_gap_cached_rev = u64::MAX;
    for app in [&mut warm, &mut cold] {
        search(app, "  ");
        assert!(!app.hold_to_arm_confirm_step);
        assert_eq!(app.all_known_chains, ["new-chain"]);
    }
    assert_eq!(warm.snapshot.fleet.rows.as_ptr(), rows);
    assert_eq!(warm.snapshot, cold.snapshot);
    assert_eq!(warm.fleet_gap_dots, cold.fleet_gap_dots);
    assert_eq!(
        warm.accesskit_bridge.revision(),
        cold.accesskit_bridge.revision()
    );
}

#[test]
fn replacements_sorts_and_empty_results_match_full_sync() {
    let mut app = fleet_app();
    for sort in [
        FleetSortBy::RealizableDesc,
        FleetSortBy::ExitGapDesc,
        FleetSortBy::LabelAsc,
        FleetSortBy::HealthFactorAsc,
    ] {
        let _ = app.update(DesktopMessage::FleetSort(sort));
        assert_synced(&app);
        for chain in [None, Some("base"), Some("ARB"), None] {
            let _ = app.update(DesktopMessage::FleetChainFilter(chain.map(String::from)));
            assert_synced(&app);
            for query in ["weth", "usdc", "Ｗ", "missing", "w", " ", "lend", ""] {
                search(&mut app, query);
            }
        }
    }
}

#[test]
fn stale_mirrors_live_values_privacy_and_frozen_rows_keep_their_fallbacks() {
    let mut app = fleet_app();
    search(&mut app, "w");
    let _ = app.dispatch_core(hydrate(12));
    search(&mut app, "we");
    assert!(
        app.visible_fleet_rows()
            .iter()
            .all(|row| row.realizable_raw == 12_000_000)
    );
    // Miss a Fleet revision without changing any row or its position.
    let _ = app.core.lock().dispatch(AppCommand::ToggleFleetPin {
        position_id: "a".into(),
    });
    search(&mut app, "wet");
    app.fleet_gap_cached_rev = 0;
    app.fleet_gap_counts = FleetGapCounts::default();
    search(&mut app, "weth");
    app.fleet_gap_dots.clear();
    search(&mut app, "we");
    let _ = app.update(DesktopMessage::TogglePrivacy);
    search(&mut app, "w");
    search(&mut app, "");
    let redacted = format!("{REDACTED_MASK} USDC");
    assert!(
        app.snapshot
            .fleet
            .rows
            .iter()
            .all(|row| row.ice_realizable.display == redacted)
    );

    let _ = app.update(DesktopMessage::SetFleetStillWater(true));
    let frozen = app.visible_fleet_rows().to_vec();
    let _ = app.dispatch_core(hydrate(15));
    let _ = app.update(DesktopMessage::FleetSearchChanged("w".into()));
    let _ = app.update(DesktopMessage::FleetSearchChanged("we".into()));
    let _ = app.update(DesktopMessage::FleetSort(FleetSortBy::ExitGapDesc));
    assert_eq!(app.visible_fleet_rows(), frozen);
    assert_eq!(&app.snapshot, app.core.lock().snapshot());
    let _ = app.update(DesktopMessage::FlushFleetPendingMoves);
    assert_synced(&app);
    assert_eq!(app.visible_fleet_rows().len(), 2);
    assert!(
        app.visible_fleet_rows()
            .iter()
            .all(|row| row.realizable_raw == 15_000_000)
    );
    search(&mut app, "wet");
}

#[test]
fn frozen_search_reuses_the_live_list_without_rebinding_the_chart() {
    let mut app = fleet_app();
    let _ = app.update(DesktopMessage::SetFleetStillWater(true));
    let frozen = app.visible_fleet_rows().to_vec();
    let dots = app.fleet_gap_dots.as_ptr();
    let _ = app.dispatch_core(hydrate(11));
    search(&mut app, "w");
    let live = app.live_fleet_rows().as_ptr();
    for query in ["we", "wet", "weth", "w"] {
        search(&mut app, query);
        assert_eq!(app.live_fleet_rows().as_ptr(), live);
        assert_eq!(app.visible_fleet_rows(), frozen);
        assert_eq!(app.fleet_gap_dots.as_ptr(), dots);
    }
    // A different result with the same row count still replaces the live list.
    search(&mut app, "usdc");
    assert_eq!(app.visible_fleet_rows(), frozen);
    let _ = app.update(DesktopMessage::FlushFleetPendingMoves);
    assert_synced(&app);
    assert!(
        app.visible_fleet_rows()
            .iter()
            .map(|row| row.id.as_str())
            .eq(["b", "c"])
    );
    assert!(
        app.visible_fleet_rows()
            .iter()
            .all(|row| row.label == "USDC" && row.realizable_raw == 11_000_000)
    );
}

#[test]
fn clearing_frozen_search_keeps_chain_choices_after_an_empty_refresh() {
    let mut app = fleet_app();
    let _ = app.update(DesktopMessage::SetFleetStillWater(true));
    let mut empty = hydrate(11);
    if let AppCommand::HydrateLiveSnapshot(payload) = &mut empty {
        payload.fleet_rows.clear();
    }
    let _ = app.dispatch_core(empty);
    assert_eq!(app.live_fleet_rows(), []);
    assert_eq!(app.visible_fleet_rows().len(), 4);
    search(&mut app, "w");
    search(&mut app, "");
    assert_eq!(app.all_known_chains, ["arb", "base"]);
}

#[test]
fn frozen_filter_borrows_until_the_first_real_replacement() {
    let mut app = fleet_app();
    search(&mut app, "w");
    let rows = app.live_fleet_rows().as_ptr();
    let _ = app.update(DesktopMessage::SetFleetStillWater(true));
    search(&mut app, "weth");
    assert_eq!(app.live_fleet_rows().as_ptr(), rows);
    search(&mut app, "usdc");
    assert_eq!(app.visible_fleet_rows().as_ptr(), rows);
    assert_ne!(app.live_fleet_rows(), app.visible_fleet_rows());
    let _ = app.update(DesktopMessage::FlushFleetPendingMoves);
    assert_synced(&app);
    assert!(
        app.visible_fleet_rows()
            .iter()
            .all(|row| row.label == "USDC")
    );
}

#[test]
fn frozen_filter_rejects_a_delta_from_a_missed_equal_size_replacement() {
    let mut app = fleet_app();
    search(&mut app, "weth");
    let _ = app.update(DesktopMessage::SetFleetStillWater(true));
    let frozen = app.visible_fleet_rows().to_vec();

    // Only the core observes the swap. The next edit changes just its controls,
    // but the desktop still shows the previous two rows and their gap map.
    let _ = app.core.lock().dispatch(AppCommand::UpdateFleetFilter {
        search_query: "usd".into(),
        chain_filter: None,
        sort_by: app.snapshot.fleet.sort_by,
    });
    search(&mut app, "usdc");
    assert_eq!(app.visible_fleet_rows(), frozen);
    assert_eq!(app.live_fleet_rows().len(), frozen.len());
    assert_eq!(app.fleet_gap_counts.critical, 1);

    let _ = app.update(DesktopMessage::FlushFleetPendingMoves);
    assert_synced(&app);
    assert_eq!(app.visible_fleet_rows(), app.live_fleet_rows());
    assert_eq!(app.fleet_gap_counts.critical, 0);
}

#[test]
fn thaw_after_reverting_a_queued_sort_keeps_live_rows_and_rebuilds_the_map() {
    let mut app = fleet_app();
    let original = app.snapshot.fleet.sort_by;
    let _ = app.update(DesktopMessage::SetFleetStillWater(true));
    let _ = app.update(DesktopMessage::FleetSort(FleetSortBy::LabelAsc));
    let _ = app.dispatch_core(hydrate(11));
    let _ = app.update(DesktopMessage::FleetSort(original));
    let live = app.live_fleet_rows().as_ptr();
    let rev = app.snapshot.slice_revs.fleet_rev;
    assert_synced(&app);
    assert_ne!(app.visible_fleet_rows(), app.live_fleet_rows());

    let _ = app.update(DesktopMessage::FlushFleetPendingMoves);
    assert_eq!(app.snapshot.slice_revs.fleet_rev, rev + 1);
    assert_eq!(app.live_fleet_rows().as_ptr(), live);
    assert_eq!(app.visible_fleet_rows(), app.live_fleet_rows());
    assert_eq!(app.fleet_pending_sort, None);
    assert_eq!(app.fleet_pending_moves, 0);
    assert_synced(&app);
}
