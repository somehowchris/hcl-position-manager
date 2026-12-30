//! Keeps old `eth_getLogs` windows away from gateway nodes that hold only the newest blocks.
//!
//! eRPC can pick such a node as one of its three voters, reject it locally and cancel the other
//! two requests, so the read fails although enough archives could answer. The request header
//! [`crate::guard::ERPC_USE_UPSTREAM_HEADER`] leaves these nodes out. Two nodes still have to
//! agree.
//!
//! A read goes out as usual first. If it is refused in this way, it is repeated once with the
//! header, and if that helps, later windows that such a node cannot hold use the header at once.
//! If one of those fails for good, it gets the usual request too, so that no old window fails here
//! that the usual request could read.
//!
//! Repeated calls at old blocks use the header at once ([`LogRouteMemo::for_old_state`]).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use alloy_rpc_types_eth::Log;
use hpm_domain::Chain;

use crate::logs::{
    BlockWindow, is_log_limit_error, is_log_rate_limit_error, is_log_transient_timeout_error,
};
use crate::types::RpcError;

/// Blocks behind the head that the shipped gateway nodes named "recent" can serve
/// (`maxAvailableRecentBlocks`).
const RECENT_NODE_BLOCKS: u64 = 128;

/// Which nodes of the gateway may answer a read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LogRoute {
    /// As the gateway decides.
    AnyNode,
    /// All except nodes that keep only the newest blocks.
    SkipRecentNodes,
}

impl LogRoute {
    pub(crate) const fn other(self) -> Self {
        match self {
            Self::AnyNode => Self::SkipRecentNodes,
            Self::SkipRecentNodes => Self::AnyNode,
        }
    }
}

/// What one client has learned about one chain's gateway.
#[derive(Debug)]
pub(crate) struct LogRouteMemo {
    skip_recent: AtomicBool,
    /// Highest block at the end of a scan or in a header. The chain is at least this high.
    newest_seen: AtomicU64,
}

impl LogRouteMemo {
    pub(crate) const fn new() -> Self {
        Self {
            skip_recent: AtomicBool::new(false),
            newest_seen: AtomicU64::new(0),
        }
    }

    pub(crate) fn note_height(&self, block: u64) {
        let _ = self.newest_seen.fetch_max(block, Ordering::Relaxed);
    }

    /// The routes for the attempts of a call at `block`. If a recent node is picked as a voter for
    /// old state, the vote can fail for minutes, since the gateway keeps its ranking of the nodes.
    /// The usual route comes back now and then, in case that the gateway has no other nodes.
    pub(crate) fn for_old_state(&self, block: u64) -> impl Iterator<Item = LogRoute> + use<> {
        let is_old = self.is_old(block);
        (1_u32..).map(move |attempt| {
            if is_old && !attempt.is_multiple_of(4) {
                LogRoute::SkipRecentNodes
            } else {
                LogRoute::AnyNode
            }
        })
    }

    /// Whether a recent node certainly lacks the first block of a window.
    pub(crate) fn is_old(&self, from_block: u64) -> bool {
        from_block.saturating_add(RECENT_NODE_BLOCKS) < self.newest_seen.load(Ordering::Relaxed)
    }

    /// The route to try first. A batch has one header for all its windows, so a single newer
    /// window keeps the whole batch on the usual route.
    pub(crate) fn first(&self, mut from_blocks: impl Iterator<Item = u64>) -> LogRoute {
        if self.skip_recent.load(Ordering::Relaxed) && from_blocks.all(|from| self.is_old(from)) {
            LogRoute::SkipRecentNodes
        } else {
            LogRoute::AnyNode
        }
    }

    /// Whether a window that failed on `route` is worth one request on the other route.
    pub(crate) fn should_repeat(&self, route: LogRoute, from_block: u64, error: &RpcError) -> bool {
        match route {
            LogRoute::SkipRecentNodes => !is_handled_by_scan(error),
            // Checked before any handling of limits: the text can contain a node's result hash,
            // whose digits may look like a status code.
            LogRoute::AnyNode => {
                is_pruned_voter(error) || (self.is_old(from_block) && is_failed_node(error))
            }
        }
    }

    /// Chooses between a window's first error on `route` and its repeat on the other route, and
    /// remembers a route that worked.
    pub(crate) fn settle(
        &self,
        route: LogRoute,
        first: RpcError,
        repeat: Result<Vec<Log>, RpcError>,
    ) -> Result<Vec<Log>, RpcError> {
        let is_handled = repeat.as_ref().err().is_some_and(is_handled_by_scan);
        match route {
            LogRoute::AnyNode if repeat.is_ok() || is_handled => {
                self.skip_recent.store(true, Ordering::Relaxed);
                repeat
            }
            LogRoute::AnyNode => Err(name_both(first, repeat.err())),
            LogRoute::SkipRecentNodes => {
                if repeat.is_ok() {
                    self.skip_recent.store(false, Ordering::Relaxed);
                }
                // The recent nodes only repeat that they lack the block. The first error says what
                // went wrong, and the scan may ask again after it.
                if repeat.as_ref().is_err_and(is_pruned_voter) {
                    Err(first)
                } else {
                    repeat
                }
            }
        }
    }
}

/// Splits the windows to repeat into requests: the old ones share one, every other window goes
/// alone.
pub(crate) fn repeat_groups<T>(
    memo: &LogRouteMemo,
    refused: Vec<(BlockWindow, T)>,
) -> impl Iterator<Item = Vec<(BlockWindow, T)>> {
    let (old, newer): (Vec<_>, Vec<_>) = refused
        .into_iter()
        .partition(|(window, _)| memo.is_old(window.from));
    std::iter::once(old)
        .chain(newer.into_iter().map(|item| vec![item]))
        .filter(|group| !group.is_empty())
}

/// Builds the error of a window whose whole batch failed.
pub(crate) fn batch_error(chain: Chain, detail: &str) -> RpcError {
    RpcError::RpcCallFailed {
        chain,
        method: "eth_getLogs",
        detail: String::from(detail),
    }
}

/// Adds to a refusal why its repeat failed as well.
fn name_both(first: RpcError, repeat: Option<RpcError>) -> RpcError {
    match (first, repeat) {
        (
            RpcError::RpcCallFailed {
                chain,
                method,
                detail,
            },
            Some(RpcError::RpcCallFailed { detail: again, .. }),
        ) => RpcError::RpcCallFailed {
            chain,
            method,
            detail: format!("{detail}; without the recent nodes: {again}"),
        },
        (first, _) => first,
    }
}

/// The scan backs off, waits or asks for less after these, so they need no other route.
fn is_handled_by_scan(error: &RpcError) -> bool {
    matches!(error, RpcError::RpcCallFailed { detail, .. }
        if is_log_rate_limit_error(detail)
            || is_log_limit_error(detail)
            || is_log_transient_timeout_error(detail))
}

/// The gateway picked a node that lacks the block as a voter. It names that inside
/// `ErrConsensusLowParticipants`, or alone if two such nodes were picked and so agree.
fn is_pruned_voter(error: &RpcError) -> bool {
    names_all(error, &["ErrUpstreamBlockUnavailable"])
}

/// The gateway passed on the failure of a single node. It does so if one voter is pruned and
/// another one is down, without naming the pruned one.
fn is_failed_node(error: &RpcError) -> bool {
    names_all(
        error,
        &["ErrUpstreamRequest", "ErrEndpointTransportFailure"],
    ) || names_all(
        error,
        &["ErrUpstreamRequest", "ErrEndpointCapacityExceeded"],
    )
}

fn names_all(error: &RpcError, names: &[&str]) -> bool {
    matches!(error, RpcError::RpcCallFailed { detail, .. }
        if names.iter().all(|name| detail.contains(name)))
}
