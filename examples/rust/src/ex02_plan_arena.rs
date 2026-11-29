//! SDK Example 02: Programmatic zero-`dyn` Flow DAG planning with `FlowDagArena` and `FlowPlanner`.

// #region plan_arena
use hpm_domain::{AssetId, AsyncExecutionStrategy, Chain};
use hpm_flow::{FlowDagArena, FlowPlanner, FlowPlannerConfig};

/// Builds a `FlowPlanner` configured for `ParallelPreAsync` wave partitioning and plans an arena.
///
/// # Errors
///
/// Returns an error string if planning fails.
pub fn plan_static_action_graph() -> Result<String, String> {
    let mut config = FlowPlannerConfig::new(AssetId::native(Chain::Base));
    config.async_strategy = AsyncExecutionStrategy::ParallelPreAsync;
    let planner = FlowPlanner::new(config);
    let arena = FlowDagArena::default();

    let output = planner
        .plan(arena, Vec::new())
        .map_err(|e| format!("flow planning failed: {e}"))?;

    Ok(format!("{}", output.response.plan_id))
}
// #endregion plan_arena
