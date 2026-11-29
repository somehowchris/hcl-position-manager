//! SDK Example 04: Fail-closed local REVM 42 offline witness simulator and risk guard evaluation.

// #region local_revm_sim
use hpm_domain::Chain;
use hpm_kernel::{exceeds_drain_guard_u128, inefficiency_gap_bps_u128};
use hpm_sim::{
    OfflineWitnessDb, OfflineWitnessSnapshot, SimBackendDb, Simulator, WitnessMissPolicy,
};

/// Constructs an air-gapped fail-closed REVM 42 `Simulator` and evaluates canonical drain guards.
///
/// # Errors
///
/// Returns an error string if guard math overflows or invariants fail.
pub fn build_fail_closed_offline_simulator() -> Result<u64, String> {
    let snapshot = OfflineWitnessSnapshot::default();
    let witness_db = OfflineWitnessDb::new(snapshot, WitnessMissPolicy::FailClosed);
    let simulator = Simulator::new(SimBackendDb::OfflineWitness(witness_db));

    // Exact cross-multiplied drain guard (250 bps ceiling, zero floats).
    let pre_nav: u128 = 42_804_010_000;
    let post_exit: u128 = 42_630_500_000;
    let blocked = exceeds_drain_guard_u128(pre_nav, post_exit, 250)
        .map_err(|e| format!("drain guard overflow: {e}"))?;
    let spread_bps = inefficiency_gap_bps_u128(pre_nav, post_exit)
        .map_err(|e| format!("spread bps overflow: {e}"))?;

    if blocked || spread_bps != 41 {
        return Err(format!(
            "unexpected guard outcome: blocked={blocked}, spread_bps={spread_bps}"
        ));
    }
    if simulator.backend().pinned_header().is_some() {
        return Err(String::from("expected unpinned default snapshot"));
    }

    Ok(Chain::Base.chain_id().0)
}
// #endregion local_revm_sim
