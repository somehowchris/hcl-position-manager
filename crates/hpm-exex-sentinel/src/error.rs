//! Typed error and non-blocking warning taxonomy for `hpm-exex-sentinel`
//! (`SPEC-14 §5.4`, `ADR-030`).
//!
//! Maps every Sentinel error cleanly to canonical `DiagSchema::V21` [`DiagCode`] entries
//! (`E9001..=E9007`, `E9100..=E9102`, `E9110..=E9112`, `E9120..=E9122`, `E9130`, `E7100`) and
//! every non-blocking operational degradation warning to `W9150..=W9155`.

use alloy_primitives::{B256, U256};
use hpm_domain::{Chain, DiagCode};
use hpm_exex_core::ExExCoreError;
use hpm_kernel::KernelMathError;
use hpm_lowering::LoweringError;
use hpm_routing::RoutingError;
use hpm_sim::SimError;

/// ONNX inference tier label reported inside [`SentinelWarning::OnnxSidecarDegraded`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-tier SPEC-14 §4.2 ONNX inference pipeline ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OnnxTierLabel {
    /// Pre-execution raw calldata + target bytecode triage (`lane_id = 0`, 1.0 ms deadline).
    TierA,
    /// Post-`evm2` deep 32-frame + 64-state-diff classification (`lane_id = 1`, 3.0 ms deadline).
    TierB,
}

impl OnnxTierLabel {
    /// Canonical lowercase label string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TierA => "tier_a",
            Self::TierB => "tier_b",
        }
    }
}

/// Canonical typed error enum returned by `hpm-exex-sentinel` policy, prefilter, simulator,
/// optimizer, anti-bait, hot-exit, ONNX client, and guardian dispatcher operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SentinelError {
    /// HCL `policy "protect"` violated its referenced `risk_mandate` or failed schema validation
    /// (`E9100`).
    #[error("[E9100] protect policy mandate or schema violation: {0}")]
    ProtectPolicyMandateViolation(String),

    /// HCL `policy "protect"` threshold, multiplier, or probability parameter is out of valid
    /// basis-point bounds (`E9101`).
    #[error("[E9101] protect policy invalid threshold or basis-point bound: {0}")]
    ProtectPolicyInvalidThresholdBps(String),

    /// HCL `policy "protect"` named an exit recipient that is neither the holder nor a
    /// mandate-allowlisted recipient (`E9102`).
    #[error("[E9102] protect policy foreign exit recipient: {0}")]
    ProtectPolicyForeignRecipient(String),

    /// No fresh pre-computed or live-routed exit plan is available for the triggered position
    /// (`E9110`).
    #[error("[E9110] hot exit route unavailable: {0}")]
    HotExitRouteUnavailable(String),

    /// Layer-1 anti-bait credibility probe, bundle conditioning, or precondition invariant failed
    /// (`E9111`).
    #[error("[E9111] anti-bait credibility or precondition check failed: {0}")]
    AntiBaitCredibilityFailed(String),

    /// Layer-4 rolling 24-hour cumulative protection cost cap exceeded (`E9112`).
    #[error(
        "[E9112] 24h griefing budget exhausted for position {position_key}: spent={spent_24h_base}, next={next_cost_base}, cap_bps={max_bps}"
    )]
    GriefingBudgetExhausted {
        /// Position identifier whose rolling 24-hour budget was exhausted.
        position_key: B256,
        /// Cumulative protection cost already incurred in the trailing 24 hours.
        spent_24h_base: U256,
        /// Candidate next exit cost in base-currency units.
        next_cost_base: U256,
        /// Policy rolling 24-hour cost cap in basis points of `V_pre`.
        max_bps: u16,
    },

    /// Plain EOA automated protection requires protocol-native `NativeArg` bounds (`E7100`,
    /// `ADR-029 §3` / `SPEC-14 §3.6`).
    #[error("[E7100] EOA guardian exit lacks NativeArg on-chain bounds: {0}")]
    EoaGuardUnenforceable(String),

    /// ONNX sidecar returned a protocol, vocabulary, or lane error (`E9120`).
    #[error("[E9120] ONNX sidecar protocol error: {0}")]
    OnnxSidecarProtocol(String),

    /// ONNX model SHA-256 digest or golden-vector self-test mismatched `models/manifest.toml`
    /// (`E9121`).
    #[error("[E9121] ONNX manifest or model digest mismatch: {0}")]
    OnnxManifestMismatch(String),

    /// ONNX sidecar verdict failed `sum(class_probs_bps) == 10_000` or uncertainty bounds
    /// (`E9122`).
    #[error("[E9122] ONNX invalid verdict: {0}")]
    OnnxInvalidVerdict(String),

    /// Guardian UDS peer credentials, HMAC-SHA256 key/tag, TTL bound, or monotonic `intent_seq`
    /// check failed (`E9130`).
    #[error("[E9130] guardian IPC authentication failed: {0}")]
    GuardianIpcAuthFailed(String),

    /// Durable `sentinel_state.redb` checkpoint or audit store error (`E9001`).
    #[error("[E9001] sentinel checkpoint or WAL store error: {0}")]
    WalOrCheckpoint(String),

    /// Underlying `hpm-exex-core` overlay, checkpoint, IPC, or wire error.
    #[error("exex-core error: {0}")]
    Core(#[from] ExExCoreError),

    /// Underlying `hpm-sim` counterfactual `evm2` simulation error.
    #[error("simulation error: {0}")]
    Simulation(#[from] SimError),

    /// Underlying `hpm-kernel` checked fixed-point arithmetic error (`E9101`).
    #[error("[E9101] protection kernel math error: {0:?}")]
    KernelMath(KernelMathError),

    /// Underlying `hpm-lowering` calldata or guard construction error.
    #[error("lowering error: {0}")]
    Lowering(#[from] LoweringError),

    /// Underlying `hpm-routing` exit route computation error.
    #[error("routing error: {0}")]
    Routing(#[from] RoutingError),

    /// Underlying OS / Unix-socket I/O error (`E9007`).
    #[error("[E9007] sentinel I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl SentinelError {
    /// Maps this error to its canonical HPM [`DiagCode`] (`E9001..=E9007`, `E9100..=E9130`,
    /// `E7100`, or underlying crate code).
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::ProtectPolicyMandateViolation(_) => DiagCode::E9100,
            Self::ProtectPolicyInvalidThresholdBps(_) | Self::KernelMath(_) => DiagCode::E9101,
            Self::ProtectPolicyForeignRecipient(_) => DiagCode::E9102,
            Self::HotExitRouteUnavailable(_) => DiagCode::E9110,
            Self::AntiBaitCredibilityFailed(_) => DiagCode::E9111,
            Self::GriefingBudgetExhausted { .. } => DiagCode::E9112,
            Self::EoaGuardUnenforceable(_) => DiagCode::E7100,
            Self::OnnxSidecarProtocol(_) => DiagCode::E9120,
            Self::OnnxManifestMismatch(_) => DiagCode::E9121,
            Self::OnnxInvalidVerdict(_) => DiagCode::E9122,
            Self::GuardianIpcAuthFailed(_) => DiagCode::E9130,
            Self::WalOrCheckpoint(_) => DiagCode::E9001,
            Self::Core(err) => err.diag_code(),
            Self::Simulation(err) => err.diag_code(),
            Self::Lowering(err) => match err {
                LoweringError::UnsupportedCapability { code, .. }
                | LoweringError::InvalidAvailability { code, .. }
                | LoweringError::StateCapacityExceeded { code, .. }
                | LoweringError::ForbiddenUnpinnedCommand { code, .. }
                | LoweringError::PolicyViolation { code, .. }
                | LoweringError::MakinaAuthorizationMissing { code }
                | LoweringError::MerkleRootMismatch { code, .. }
                | LoweringError::MissingMandatoryPostConditionGuard { code, .. } => *code,
                _ => DiagCode::E5001,
            },
            Self::Routing(err) => err.diag_code(),
            Self::Io(_) => DiagCode::E9007,
        }
    }
}

impl From<KernelMathError> for SentinelError {
    fn from(err: KernelMathError) -> Self {
        Self::KernelMath(err)
    }
}

/// Non-blocking operational warnings emitted by `hpm-exex-sentinel` (`W9150..=W9155`,
/// `SPEC-14 §5.4`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 6-warning SPEC-14 §5.4 sentinel warning taxonomy (W9150..=W9155)"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SentinelWarning {
    /// Protection or ONNX model fired in shadow mode; logged without execution effect (`W9150`).
    ShadowModeAlert {
        /// Policy label that generated the shadow alert.
        policy_label: String,
        /// Monitored position key.
        position_key: B256,
        /// Concise trigger or verdict summary.
        summary: String,
    },
    /// ONNX inference sidecar timed out or disconnected; degraded cleanly to deterministic
    /// Bloom + `evm2` + 7-trigger mode (`W9151`).
    OnnxSidecarDegraded {
        /// Affected ONNX tier (`TierA` or `TierB`).
        tier: OnnxTierLabel,
        /// Concise failure or timeout explanation.
        reason: String,
    },
    /// Preconfirmation subblock parent hash or sequence mismatched Layer-0 canonical tip and was
    /// discarded without corrupting canonical state (`W9152`).
    PreconfBaseMismatch {
        /// Affected chain.
        chain: Chain,
        /// Concise mismatch diagnostic.
        reason: String,
    },
    /// Active watchlist revision has not yet been acknowledged by `ExEx` #2 (`W9153`).
    WatchlistUnsynced {
        /// Affected chain.
        chain: Chain,
        /// Active watchlist revision emitted by Sentinel.
        active_revision: u64,
        /// Highest revision acknowledged by `hpm-exex-indexer`.
        acked_revision: u64,
    },
    /// Stage-2 speculative simulation queue saturated; dropped oldest lower-priority candidate to
    /// protect `ExExEvent::FinishedHeight` (`W9154`).
    SimQueueBackpressure {
        /// Transaction hash of the shed candidate.
        dropped_tx_hash: B256,
        /// Current queue depth at the time of shedding.
        queue_depth: usize,
    },
    /// ONNX verdict uncertainty exceeded `max_uncertainty_bps`; ML contribution forced to
    /// `AlertOnly` (`W9155`).
    HighUncertaintyAlertOnly {
        /// Observed verdict uncertainty in basis points.
        uncertainty_bps: u16,
        /// Configured policy ceiling in basis points.
        max_uncertainty_bps: u16,
    },
}

const DEC_DIGIT_STRS: [&str; 10] = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"];

const DEC_PAIR_STRS: [&str; 100] = [
    "00", "01", "02", "03", "04", "05", "06", "07", "08", "09", "10", "11", "12", "13", "14", "15",
    "16", "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29", "30", "31",
    "32", "33", "34", "35", "36", "37", "38", "39", "40", "41", "42", "43", "44", "45", "46", "47",
    "48", "49", "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "60", "61", "62", "63",
    "64", "65", "66", "67", "68", "69", "70", "71", "72", "73", "74", "75", "76", "77", "78", "79",
    "80", "81", "82", "83", "84", "85", "86", "87", "88", "89", "90", "91", "92", "93", "94", "95",
    "96", "97", "98", "99",
];

struct DecU64 {
    head: &'static str,
    tail_pairs: [u8; 10],
    tail_len: usize,
    byte_len: usize,
}

impl DecU64 {
    #[inline]
    fn from_u64(mut n: u64) -> Self {
        let mut tail_pairs = [0u8; 10];
        let mut tail_len = 0usize;
        while n >= 100 {
            let rem = u8::try_from(n % 100).unwrap_or(0);
            n /= 100;
            if let Some(slot) = tail_pairs.get_mut(tail_len) {
                *slot = rem;
            }
            tail_len = tail_len.saturating_add(1);
        }
        let rem = usize::try_from(n).unwrap_or(0);
        let head = if n >= 10 {
            DEC_PAIR_STRS.get(rem).copied().unwrap_or("00")
        } else {
            DEC_DIGIT_STRS.get(rem).copied().unwrap_or("0")
        };
        let byte_len = head.len().saturating_add(tail_len.saturating_mul(2));
        Self {
            head,
            tail_pairs,
            tail_len,
            byte_len,
        }
    }

    #[inline]
    fn push_into(&self, out: &mut String) {
        out.push_str(self.head);
        for &pair_idx in self
            .tail_pairs
            .get(..self.tail_len)
            .unwrap_or_default()
            .iter()
            .rev()
        {
            if let Some(&pair) = DEC_PAIR_STRS.get(usize::from(pair_idx)) {
                out.push_str(pair);
            }
        }
    }
}

#[inline]
fn concat_parts<const N: usize>(parts: [&str; N]) -> String {
    let mut cap = 0usize;
    for part in parts {
        cap = cap.saturating_add(part.len());
    }
    let mut out = String::with_capacity(cap);
    for part in parts {
        out.push_str(part);
    }
    out
}

impl SentinelWarning {
    /// Maps this warning to its canonical `SPEC-14 §5.4` [`DiagCode`] (`W9150..=W9155`).
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::ShadowModeAlert { .. } => DiagCode::W9150,
            Self::OnnxSidecarDegraded { .. } => DiagCode::W9151,
            Self::PreconfBaseMismatch { .. } => DiagCode::W9152,
            Self::WatchlistUnsynced { .. } => DiagCode::W9153,
            Self::SimQueueBackpressure { .. } => DiagCode::W9154,
            Self::HighUncertaintyAlertOnly { .. } => DiagCode::W9155,
        }
    }

    /// Formats a structured single-line diagnostic summary prefixed with its canonical code.
    #[must_use]
    pub fn summary_line(&self) -> String {
        match self {
            Self::ShadowModeAlert {
                policy_label,
                position_key,
                summary,
            } => {
                let mut hex_buf = alloy_primitives::hex::Buffer::<32, true>::new();
                let key_hex = hex_buf.format(&position_key.0);
                concat_parts([
                    "[W9150] shadow alert (",
                    policy_label.as_str(),
                    ", ",
                    key_hex,
                    "): ",
                    summary.as_str(),
                ])
            }
            Self::OnnxSidecarDegraded { tier, reason } => concat_parts([
                "[W9151] ONNX ",
                tier.as_str(),
                " degraded to deterministic mode: ",
                reason.as_str(),
            ]),
            Self::PreconfBaseMismatch { chain, reason } => concat_parts([
                "[W9152] preconf discontinuity on ",
                chain.slug(),
                ": ",
                reason.as_str(),
            ]),
            Self::WatchlistUnsynced {
                chain,
                active_revision,
                acked_revision,
            } => {
                const W9153_FIXED_LEN: usize = "[W9153] watchlist unsynced on ".len()
                    + ": active_rev=".len()
                    + ", acked_rev=".len();
                let slug = chain.slug();
                let active = DecU64::from_u64(*active_revision);
                let acked = DecU64::from_u64(*acked_revision);
                let mut out = String::with_capacity(
                    W9153_FIXED_LEN
                        .saturating_add(slug.len())
                        .saturating_add(active.byte_len)
                        .saturating_add(acked.byte_len),
                );
                out.push_str("[W9153] watchlist unsynced on ");
                out.push_str(slug);
                out.push_str(": active_rev=");
                active.push_into(&mut out);
                out.push_str(", acked_rev=");
                acked.push_into(&mut out);
                out
            }
            Self::SimQueueBackpressure {
                dropped_tx_hash,
                queue_depth,
            } => {
                const W9154_FIXED_LEN: usize =
                    "[W9154] sim queue backpressure (depth=".len() + "): dropped ".len();
                let depth = DecU64::from_u64(u64::try_from(*queue_depth).unwrap_or(u64::MAX));
                let mut hex_buf = alloy_primitives::hex::Buffer::<32, true>::new();
                let tx_hex = hex_buf.format(&dropped_tx_hash.0);
                let mut out = String::with_capacity(
                    W9154_FIXED_LEN
                        .saturating_add(depth.byte_len)
                        .saturating_add(tx_hex.len()),
                );
                out.push_str("[W9154] sim queue backpressure (depth=");
                depth.push_into(&mut out);
                out.push_str("): dropped ");
                out.push_str(tx_hex);
                out
            }
            Self::HighUncertaintyAlertOnly {
                uncertainty_bps,
                max_uncertainty_bps,
            } => {
                const W9155_FIXED_LEN: usize = "[W9155] ONNX uncertainty ".len()
                    + " bps > max ".len()
                    + " bps; forced AlertOnly".len();
                let unc = DecU64::from_u64(u64::from(*uncertainty_bps));
                let max = DecU64::from_u64(u64::from(*max_uncertainty_bps));
                let mut out = String::with_capacity(
                    W9155_FIXED_LEN
                        .saturating_add(unc.byte_len)
                        .saturating_add(max.byte_len),
                );
                out.push_str("[W9155] ONNX uncertainty ");
                unc.push_into(&mut out);
                out.push_str(" bps > max ");
                max.push_into(&mut out);
                out.push_str(" bps; forced AlertOnly");
                out
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sentinel_errors_map_to_canonical_v21_diag_codes() {
        let error_cases: [(SentinelError, DiagCode); 18] = [
            (
                SentinelError::ProtectPolicyMandateViolation("bad mandate".to_owned()),
                DiagCode::E9100,
            ),
            (
                SentinelError::ProtectPolicyInvalidThresholdBps("bad bps".to_owned()),
                DiagCode::E9101,
            ),
            (
                SentinelError::ProtectPolicyForeignRecipient("foreign".to_owned()),
                DiagCode::E9102,
            ),
            (
                SentinelError::HotExitRouteUnavailable("stale".to_owned()),
                DiagCode::E9110,
            ),
            (
                SentinelError::AntiBaitCredibilityFailed("bait".to_owned()),
                DiagCode::E9111,
            ),
            (
                SentinelError::GriefingBudgetExhausted {
                    position_key: B256::ZERO,
                    spent_24h_base: U256::from(100u64),
                    next_cost_base: U256::from(50u64),
                    max_bps: 300,
                },
                DiagCode::E9112,
            ),
            (
                SentinelError::OnnxSidecarProtocol("bad vocab".to_owned()),
                DiagCode::E9120,
            ),
            (
                SentinelError::OnnxManifestMismatch("sha mismatch".to_owned()),
                DiagCode::E9121,
            ),
            (
                SentinelError::OnnxInvalidVerdict("sum != 10000".to_owned()),
                DiagCode::E9122,
            ),
            (
                SentinelError::GuardianIpcAuthFailed("bad hmac".to_owned()),
                DiagCode::E9130,
            ),
            (
                SentinelError::EoaGuardUnenforceable("erc4626".to_owned()),
                DiagCode::E7100,
            ),
            (
                SentinelError::WalOrCheckpoint("redb".to_owned()),
                DiagCode::E9001,
            ),
            (
                SentinelError::Core(ExExCoreError::ReorgDepthExceeded {
                    requested_depth: 300,
                    max_depth: 256,
                }),
                DiagCode::E9002,
            ),
            (
                SentinelError::Core(ExExCoreError::OverlayPinContinuityMismatch {
                    chain: Chain::Base,
                    expected_block: 11,
                    observed_block: 12,
                    expected_parent: B256::ZERO,
                    observed_parent: B256::repeat_byte(1),
                }),
                DiagCode::E9003,
            ),
            (
                SentinelError::Core(ExExCoreError::NitroFeedSequenceGapOrDisconnect(
                    "gap".to_owned(),
                )),
                DiagCode::E9004,
            ),
            (
                SentinelError::Core(ExExCoreError::FinishedHeightStalled {
                    chain: Chain::Base,
                    finished_height: 10,
                    chain_tip: 20,
                }),
                DiagCode::E9005,
            ),
            (
                SentinelError::Core(ExExCoreError::NitroFeedSignatureInvalid("sig".to_owned())),
                DiagCode::E9006,
            ),
            (
                SentinelError::Core(ExExCoreError::IpcFraming("crc".to_owned())),
                DiagCode::E9007,
            ),
        ];

        for (err, expected) in error_cases {
            assert_eq!(err.diag_code(), expected, "error diag mismatch for {err}");
        }
    }

    #[test]
    fn sentinel_warnings_map_to_canonical_v21_diag_codes() {
        let warnings: [(SentinelWarning, DiagCode); 6] = [
            (
                SentinelWarning::ShadowModeAlert {
                    policy_label: "shield".to_owned(),
                    position_key: B256::ZERO,
                    summary: "reserve drop".to_owned(),
                },
                DiagCode::W9150,
            ),
            (
                SentinelWarning::OnnxSidecarDegraded {
                    tier: OnnxTierLabel::TierA,
                    reason: "timeout".to_owned(),
                },
                DiagCode::W9151,
            ),
            (
                SentinelWarning::PreconfBaseMismatch {
                    chain: Chain::Optimism,
                    reason: "parent mismatch".to_owned(),
                },
                DiagCode::W9152,
            ),
            (
                SentinelWarning::WatchlistUnsynced {
                    chain: Chain::Base,
                    active_revision: 3,
                    acked_revision: 2,
                },
                DiagCode::W9153,
            ),
            (
                SentinelWarning::SimQueueBackpressure {
                    dropped_tx_hash: B256::repeat_byte(0xAA),
                    queue_depth: 64,
                },
                DiagCode::W9154,
            ),
            (
                SentinelWarning::HighUncertaintyAlertOnly {
                    uncertainty_bps: 4_100,
                    max_uncertainty_bps: 2_500,
                },
                DiagCode::W9155,
            ),
        ];

        for (warn, expected) in warnings {
            assert_eq!(
                warn.diag_code(),
                expected,
                "warning diag mismatch for {}",
                warn.summary_line()
            );
            assert!(
                warn.summary_line().contains(expected.as_str()),
                "summary line must include diagnostic code"
            );
        }
    }

    #[test]
    fn summary_line_exact_parity_across_all_variants_and_edge_integers() {
        let key = B256::from_slice(&[
            0x00, 0x01, 0x0a, 0x10, 0x1f, 0x2a, 0x3b, 0x4c, 0x5d, 0x6e, 0x7f, 0x80, 0x91, 0xa2,
            0xb3, 0xc4, 0xd5, 0xe6, 0xf7, 0xfe, 0xff, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde,
            0xf0, 0x0f, 0xaa, 0x55,
        ]);
        let cases: [(SentinelWarning, String); 8] = [
            (
                SentinelWarning::ShadowModeAlert {
                    policy_label: "shield-eth".to_owned(),
                    position_key: key,
                    summary: "reserve drop 14.2%".to_owned(),
                },
                format!("[W9150] shadow alert (shield-eth, {key}): reserve drop 14.2%"),
            ),
            (
                SentinelWarning::OnnxSidecarDegraded {
                    tier: OnnxTierLabel::TierB,
                    reason: "3ms deadline exceeded".to_owned(),
                },
                "[W9151] ONNX tier_b degraded to deterministic mode: 3ms deadline exceeded"
                    .to_owned(),
            ),
            (
                SentinelWarning::PreconfBaseMismatch {
                    chain: Chain::ArbitrumOne,
                    reason: "parent hash diverged".to_owned(),
                },
                format!(
                    "[W9152] preconf discontinuity on {}: parent hash diverged",
                    Chain::ArbitrumOne
                ),
            ),
            (
                SentinelWarning::WatchlistUnsynced {
                    chain: Chain::EthereumMainnet,
                    active_revision: 0,
                    acked_revision: 9,
                },
                format!(
                    "[W9153] watchlist unsynced on {}: active_rev=0, acked_rev=9",
                    Chain::EthereumMainnet
                ),
            ),
            (
                SentinelWarning::WatchlistUnsynced {
                    chain: Chain::Base,
                    active_revision: u64::MAX,
                    acked_revision: 100,
                },
                format!(
                    "[W9153] watchlist unsynced on {}: active_rev={}, acked_rev=100",
                    Chain::Base,
                    u64::MAX
                ),
            ),
            (
                SentinelWarning::SimQueueBackpressure {
                    dropped_tx_hash: key,
                    queue_depth: 0,
                },
                format!("[W9154] sim queue backpressure (depth=0): dropped {key}"),
            ),
            (
                SentinelWarning::SimQueueBackpressure {
                    dropped_tx_hash: B256::repeat_byte(0xFF),
                    queue_depth: 4_096,
                },
                format!(
                    "[W9154] sim queue backpressure (depth=4096): dropped {}",
                    B256::repeat_byte(0xFF)
                ),
            ),
            (
                SentinelWarning::HighUncertaintyAlertOnly {
                    uncertainty_bps: 0,
                    max_uncertainty_bps: u16::MAX,
                },
                format!(
                    "[W9155] ONNX uncertainty 0 bps > max {} bps; forced AlertOnly",
                    u16::MAX
                ),
            ),
        ];

        for (warn, expected) in cases {
            let actual = warn.summary_line();
            assert_eq!(actual, expected);
            assert_eq!(actual.capacity(), actual.len());
        }
    }
}
