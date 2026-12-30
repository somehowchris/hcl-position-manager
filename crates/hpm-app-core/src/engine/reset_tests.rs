use super::*;
use crate::fixtures::{DEMO_HOLDER_ADDRESS, DEMO_SUBMITTER_ADDRESS, SAMPLE_HCL_STRATEGY};

fn filtered_demo() -> AppCore {
    let mut core = AppCore::with_fixture_demo(TestHarnessConfig::default());
    core.dispatch(AppCommand::UpdateFleetFilter {
        search_query: String::from("no matching position"),
        chain_filter: None,
        sort_by: FleetSortBy::RealizableDesc,
    });
    assert_ne!(core.hidden_fleet_rows.capacity(), 0);
    core
}

#[test]
fn watch_only_releases_prior_portfolio_and_parsed_source_before_fetch() {
    let mut core = filtered_demo();
    assert!(core.intel_cache.cached_clamped_cursor().is_some());
    let out = core.dispatch(AppCommand::SetWatchOnlyAddress {
        address: String::from(DEMO_SUBMITTER_ADDRESS),
    });
    assert_eq!(out.dirty.mask, DirtySlices::ALL);
    assert_eq!(
        core.snapshot.history.query_status,
        HistoryQueryStatus::Loading
    );
    assert_eq!(core.raw_fleet.capacity(), 0);
    assert_eq!(core.hidden_fleet_rows.capacity(), 0);
    assert_eq!(core.raw_strata.capacity(), 0);
    assert_eq!(core.strata_index.capacity(), 0);
    assert_eq!(core.raw_history.capacity(), 0);
    assert_eq!(core.saga_index.capacity(), 0);
    assert_eq!(core.snapshot.score.buffer, "");
    assert_eq!(core.intel_cache.cached_clamped_cursor(), None);
    assert_eq!(core.score_synced_cursor, None);

    core.dispatch(AppCommand::TogglePrivacyMode);
    assert_eq!(core.snapshot.fleet.rows.len(), 0);
    assert_eq!(core.snapshot.history.points.len(), 0);
    core.dispatch(AppCommand::EditHclBuffer {
        buffer: String::new(),
        cursor_utf16: 0,
    });
    let score = &core.snapshot.score;
    assert_eq!(
        score.analysis,
        crate::analyze_hcl_offline(&score.file_path, "", score.document_version, 0)
    );
}

#[test]
fn demo_reentry_releases_hidden_rows_and_reloads_the_sample() {
    for privacy in [PrivacyMode::Visible, PrivacyMode::Redacted] {
        let mut core = filtered_demo();
        core.dispatch(AppCommand::SetPrivacyMode { privacy });
        core.dispatch(AppCommand::EditHclBuffer {
            buffer: String::from("position \"other\" {}"),
            cursor_utf16: 3,
        });
        // Prime the sample analysis while cursor completion still parses the edited buffer.
        let sample = core.analyze_hcl_ad_hoc(SAMPLE_HCL_STRATEGY);
        core.dispatch(AppCommand::MoveHclCursor { cursor_utf16: 5 });
        core.dispatch(AppCommand::EnterDemoMode);
        assert_eq!(core.hidden_fleet_rows.capacity(), 0);
        assert_eq!(core.snapshot.fleet.rows.len(), core.raw_fleet.len());
        assert_eq!(core.snapshot.fleet.total_firn_mark.privacy, privacy);
        assert_eq!(core.snapshot.score.buffer, SAMPLE_HCL_STRATEGY);
        assert_eq!(
            core.snapshot.score.analysis.source_blake3_hex,
            sample.source_blake3_hex
        );
        assert_eq!(core.intel_cache.cached_clamped_cursor(), Some(0));
        assert_eq!(core.score_synced_cursor, Some(0));
    }
}

#[test]
fn history_failure_keeps_same_wallet_points_only() {
    let mut core = AppCore::with_fixture_demo(TestHarnessConfig::default());
    let original = core.snapshot.history.points.clone();
    assert_ne!(original.len(), 0);
    for address in [DEMO_HOLDER_ADDRESS, DEMO_SUBMITTER_ADDRESS] {
        core.dispatch(AppCommand::QueryHistoryAddress {
            address: String::from(address),
            window_days: 30,
        });
        core.dispatch(AppCommand::HistoryQueryFailed {
            request_seq: core.active_history_seq.expect("active history fetch"),
            detail: String::from("connection dropped"),
        });
        let history = &core.snapshot.history;
        assert!(matches!(
            history.query_status,
            HistoryQueryStatus::Error { .. }
        ));
        assert!(!history.export_ready);
        if address == DEMO_HOLDER_ADDRESS {
            assert_eq!(history.points, original);
            assert_eq!(core.raw_history.len(), original.len());
        } else {
            assert_eq!(history.points.capacity(), 0);
            assert_eq!(core.raw_history.capacity(), 0);
            assert_eq!(history.completed_address, None);
        }
    }
}
