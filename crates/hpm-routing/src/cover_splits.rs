//! Deterministic repair search for exact-output splits that proportional shapes can miss.

#![expect(
    clippy::redundant_pub_crate,
    reason = "router helpers must remain internal"
)]

use alloy_primitives::U256;
use hpm_pool_state::PoolSnapshot;
use smallvec::SmallVec;

use crate::error::RoutingError;
use crate::num::u256_mul_div_floor;
use crate::replay::{ProbeOutput, ShapeProbe, SplitShape};
use crate::subgraph::CandidatePath;

/// At small scales, include every unit. At larger scales, cap the number of point quotes per path.
pub(super) const EXACT_GRID_CEILING: u128 = 300;
const SAMPLED_LEVELS: u128 = 16;
const MAX_GRID_NODES: u32 = 65_536;

#[derive(Clone, Copy, Debug)]
pub(super) struct CoverTarget {
    pub(super) demand_index: usize,
    pub(super) output: U256,
    pub(super) ceiling: U256,
    pub(super) reference_floor: U256,
    pub(super) slippage_bps: u16,
}

impl CoverTarget {
    pub(super) fn floor_at(self, input: U256) -> Option<U256> {
        u256_mul_div_floor(self.reference_floor, input, self.ceiling).ok()
    }

    pub(super) fn admits(self, input: U256, output: ProbeOutput) -> bool {
        output.amount >= self.output
            && self
                .floor_at(input)
                .is_some_and(|floor| output.floor >= floor)
    }

    pub(super) fn price_breach(self, input: U256, output: ProbeOutput) -> Option<RoutingError> {
        if output.amount < self.output {
            return None;
        }
        let reference_floor = self.floor_at(input)?;
        (output.floor < reference_floor).then_some(RoutingError::PriceDeviation {
            demand_index: self.demand_index,
            enforceable_out: output.floor,
            reference_floor,
        })
    }
}

#[derive(Clone, Copy, Debug)]
struct Point {
    input: u128,
    output: ProbeOutput,
}

#[derive(Debug)]
struct PathPoints<'a> {
    path: &'a CandidatePath,
    points: Vec<Point>,
}

pub(super) struct GridOutcome {
    pub(super) cover: Option<(SplitShape, U256)>,
    pub(super) max_out: U256,
    pub(super) complete: bool,
    pub(super) price_breach: Option<RoutingError>,
}

pub(super) fn search_cover_splits(
    snapshot: &PoolSnapshot,
    paths: &[CandidatePath],
    path_caps: &[Option<U256>],
    target: CoverTarget,
    max_splits: u8,
) -> GridOutcome {
    let limit = u128::try_from(target.ceiling).unwrap_or(u128::MAX);
    let exact_grid = limit <= EXACT_GRID_CEILING;
    let mut candidates = Vec::with_capacity(paths.len());
    for (path, &cap) in paths.iter().zip(path_caps) {
        // Small grids can visit the entire range even if an earlier search inferred a cap.
        let high = if exact_grid {
            limit
        } else {
            cap.and_then(|value| u128::try_from(value).ok())
                .unwrap_or(limit)
                .min(limit)
        };
        let shape = SplitShape {
            paths: core::iter::once(path.clone()).collect(),
            weights: smallvec::smallvec![1],
        };
        let mut probe = ShapeProbe::new(snapshot, &shape);
        let samples = if exact_grid {
            high
        } else {
            high.min(SAMPLED_LEVELS)
        };
        let mut points = Vec::with_capacity(usize::try_from(samples).unwrap_or_default());
        for step in 1..=samples {
            // Distribute the remainder across the grid without overflowing a u128 product.
            let input = u256_mul_div_floor(U256::from(high), U256::from(step), U256::from(samples))
                .unwrap_or(U256::ZERO);
            if let Ok(output) = probe.quote(input, target.slippage_bps)
                && !output.amount.is_zero()
                && let Ok(input) = u128::try_from(input)
            {
                points.push(Point { input, output });
            }
        }
        if !points.is_empty() {
            candidates.push(PathPoints { path, points });
        }
    }

    let mut search = GridSearch {
        target,
        limit,
        max_splits: usize::from(max_splits),
        nodes_left: MAX_GRID_NODES,
        best: None,
        max_out: U256::ZERO,
        price_breach: None,
    };
    search.visit(&candidates, 0, ProbeOutput::default(), &mut SmallVec::new());
    let disjoint = paths.iter().enumerate().all(|(index, path)| {
        paths
            .iter()
            .skip(index.saturating_add(1))
            .all(|other| pool_disjoint(path, other))
    });
    GridOutcome {
        cover: search.best.map(|(input, _, legs)| {
            let (paths, weights) = legs
                .into_iter()
                .map(|(row, input)| (row.path.clone(), input))
                .unzip();
            (SplitShape { paths, weights }, U256::from(input))
        }),
        max_out: search.max_out,
        complete: exact_grid && disjoint && search.nodes_left != 0,
        price_breach: search.price_breach,
    }
}

type GridLegs<'a, 'p> = SmallVec<[(&'a PathPoints<'p>, u128); 6]>;

struct GridSearch<'a, 'p> {
    target: CoverTarget,
    limit: u128,
    max_splits: usize,
    nodes_left: u32,
    best: Option<(u128, U256, GridLegs<'a, 'p>)>,
    max_out: U256,
    price_breach: Option<RoutingError>,
}

impl<'a, 'p> GridSearch<'a, 'p> {
    fn visit(
        &mut self,
        candidates: &'a [PathPoints<'p>],
        spent: u128,
        output: ProbeOutput,
        legs: &mut GridLegs<'a, 'p>,
    ) {
        self.max_out = self.max_out.max(output.amount);
        let input = U256::from(spent);
        if self.target.admits(input, output) {
            if self.best.as_ref().is_none_or(|(input, floor, _)| {
                spent < *input || (spent == *input && output.floor > *floor)
            }) {
                self.best = Some((spent, output.floor, legs.clone()));
            }
            return;
        }
        if self.price_breach.is_none() {
            self.price_breach = self.target.price_breach(input, output);
        }
        if legs.len() >= self.max_splits {
            return;
        }
        for (index, row) in candidates.iter().enumerate() {
            if legs
                .iter()
                .any(|(active, _)| !pool_disjoint(row.path, active.path))
            {
                continue;
            }
            let rest = candidates
                .get(index.saturating_add(1)..)
                .unwrap_or_default();
            for point in &row.points {
                let Some(total) = spent.checked_add(point.input) else {
                    break;
                };
                if total > self.limit || self.best.as_ref().is_some_and(|(best, ..)| total > *best)
                {
                    break;
                }
                if self.nodes_left == 0 {
                    return;
                }
                self.nodes_left = self.nodes_left.saturating_sub(1);
                let (Some(amount), Some(floor)) = (
                    output.amount.checked_add(point.output.amount),
                    output.floor.checked_add(point.output.floor),
                ) else {
                    continue;
                };
                legs.push((row, point.input));
                self.visit(rest, total, ProbeOutput { amount, floor }, legs);
                legs.pop();
            }
        }
    }
}

pub(super) fn pool_disjoint(a: &CandidatePath, b: &CandidatePath) -> bool {
    a.hops
        .iter()
        .all(|x| b.hops.iter().all(|y| x.pool_id != y.pool_id))
}
