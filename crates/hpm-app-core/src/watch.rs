//! Bounded `WatchSnapshotV1` encoder (`<= 16,384` bytes), zero-custody [`WatchActionIntent`],
//! and revocable disarm-only [`PolicyPauseCapability`] (`NAT-007`, `SPEC-17 §3.3`).
//!
//! Security guarantee: Apple Watch (`watchOS`) holds **zero** EVM private keys, can **never** sign
//! or broadcast transactions, and its [`PolicyPauseCapability`] is structurally incapable of
//! resuming policies, weakening mandates, or authorizing transaction execution!

use std::collections::BTreeSet;

use hmac::{Hmac, Mac as _};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq as _;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::model::{PrivacyMode, ViewModelSnapshot};

/// Hard maximum serialized byte ceiling for `WatchSnapshotV1` (`16 KiB` = `16,384` bytes).
pub const WATCH_SNAPSHOT_MAX_BYTES: usize = 16_384;

/// Maximum alert summaries retained in `WatchSnapshotV1`.
pub const WATCH_MAX_ALERTS: usize = 4;

/// Maximum active saga summaries retained in `WatchSnapshotV1`.
pub const WATCH_MAX_SAGAS: usize = 3;

/// Maximum character length of `sentinel_summary` (`SPEC-17 §3.3`).
pub const WATCH_MAX_SUMMARY_CHARS: usize = 64;

/// Current `WatchSnapshotV1` schema version.
pub const WATCH_SNAPSHOT_SCHEMA_VERSION: u16 = 1;

/// Default policy pause auto-resume duration (`1 hour` = `3,600 s`, `SPEC-17 §3.3`).
pub const DEFAULT_PAUSE_DURATION_SECS: u64 = 3_600;

/// Minimum allowed policy pause duration (`1 hour`).
pub const MIN_PAUSE_TTL_SECS: u64 = DEFAULT_PAUSE_DURATION_SECS;

/// Maximum allowed policy pause duration (`24 hours`).
pub const MAX_PAUSE_TTL_SECS: u64 = 86_400;

/// Validates that a `position_id` identifies strictly one concrete position (rejecting empty
/// strings, wildcards such as `"*"` or `"all"`, whitespace, or comma-separated multi-position lists).
#[must_use]
pub fn is_single_position_id(position_id: &str) -> bool {
    let trimmed = position_id.trim();
    if trimmed.is_empty() || trimmed != position_id {
        return false;
    }
    if trimmed == "*" || trimmed.eq_ignore_ascii_case("all") {
        return false;
    }
    !trimmed
        .bytes()
        .any(|b| b == b'*' || b == b',' || b == b';' || b.is_ascii_whitespace())
}

/// Binary framing magic prefix for compact tagged `WatchSnapshotV1` transport.
const WATCH_BIN_MAGIC: [u8; 4] = *b"HPMW";
const WATCH_BIN_HEADER_LEN: usize = 4 + 2 + 4; // magic + schema_version + payload_len
const WATCH_BIN_CHECKSUM_LEN: usize = 4; // truncated BLAKE3 frame integrity check

type HmacSha256 = Hmac<Sha256>;

/// Compact alert summary embedded inside [`WatchSnapshotV1`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchAlertSummary {
    /// Alert event ID.
    pub event_id: String,
    /// Chain short label (`"Base"`, `"ETH"`).
    pub chain_label: String,
    /// Short trigger title (bounded `<= 48` chars when projected).
    pub trigger_kind: String,
    /// Severity tier (`0..=3`).
    pub severity: u8,
    /// Counterfactual avoided loss in bps (`None` when privacy-redacted).
    pub avoided_loss_bps: Option<u32>,
    /// Whether operator already acknowledged this alert.
    pub acknowledged: bool,
}

/// Compact bridge saga summary embedded inside [`WatchSnapshotV1`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchSagaSummary {
    /// Short 6-hex saga identifier tail.
    pub saga_id_short: String,
    /// Route label without wallet addresses (e.g., `"ETH\u{2192}Base \u{00b7} USDC"`).
    pub route_label: String,
    /// Current phase index (`0..=4`).
    pub phase_index: u8,
    /// Short phase label (e.g., `"Bridge Transit"` / `"Approve Wave 1"`).
    pub phase_label: String,
    /// Conservative p50 ETA in seconds.
    pub eta_secs: u64,
    /// Confirmation depth summary (e.g., `"4/6"`).
    pub confirmations_text: String,
}

/// Bounded, zero-float, zero-key `WatchSnapshotV1` wire contract (`<= 16,384` bytes, `NAT-007`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchSnapshotV1 {
    /// Wire schema version (`1`).
    pub schema_version: u16,
    /// Snapshot generation timestamp (Unix ms).
    pub generated_at_unix_ms: u64,
    /// Explicit staleness horizon (Unix ms).
    pub stale_after_unix_ms: u64,
    /// `true` when monetary balances have been redacted to `••••`.
    pub privacy_redacted: bool,
    /// Base valuation ticker (`"USDC"`, `"ETH"`, `"cbBTC"`).
    pub base_currency: String,
    /// Pre-formatted net realizable display string (or `"••••"` when redacted).
    pub net_realizable_display: String,
    /// Pre-formatted 24h delta display string (or `"••••"` when redacted).
    pub delta_24h_display: String,
    /// Integer exit friction gap in basis points.
    pub exit_gap_bps: u32,
    /// Minimum health factor in integer bps (`21_400` = `2.14`).
    pub min_health_factor_bps: Option<u32>,
    /// Overall Sentinel severity (`0=Nominal`, `1=Caution`, `2=High`, `3=Critical`).
    pub sentinel_severity: u8,
    /// Short Sentinel status summary (bounded `<= 64` chars).
    pub sentinel_summary: String,
    /// Active alerts (capped `<= 4` items when projected).
    pub active_alerts: Vec<WatchAlertSummary>,
    /// Active bridge sagas (capped `<= 3` items when projected).
    pub active_sagas: Vec<WatchSagaSummary>,
    /// Active 6-hex `approval_digest` tail during phone/desktop signing handoff.
    pub active_signing_digest_tail: Option<String>,
    /// Optional nonce for a revocable disarm-only `PolicyPauseCapability`.
    pub pause_capability_nonce: Option<u64>,
}

/// Closed, strictly zero-custody watchOS action intents (`NAT-007`).
///
/// Structurally omits any transaction-signing, approval, broadcast, resume, or mandate-edit action.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 4-variant zero-custody WatchActionIntent contract (NAT-007)"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum WatchActionIntent {
    /// Locally suppresses a passive alert for `duration_secs`.
    SilencePassiveAlert {
        /// Target alert ID.
        alert_id: String,
        /// Suppression duration in seconds.
        duration_secs: u64,
    },
    /// Marks a Sentinel alert acknowledged (silences repeat wrist haptic retry).
    AcknowledgeSentinelEvent {
        /// Target Sentinel event ID.
        event_id: String,
    },
    /// Fail-safe **disarm-only** pause of an off-chain automation policy via a revocable
    /// non-EVM [`PolicyPauseCapability`].
    PauseAutomationPolicy {
        /// Target automation policy ID.
        policy_id: String,
        /// Requested pause duration in seconds (`3_600..=86_400`, bounded by capability).
        pause_ttl_secs: u64,
        /// Revocable disarm-only capability provisioned by the paired companion app.
        capability: PolicyPauseCapability,
    },
    /// Triggers `NSUserActivity` handoff to open the full triage/review surface on iPhone or Mac.
    HandoffToCompanion {
        /// Canonical activity type (e.g., `"org.hpm.glacier.activity.triage-sentinel"`).
        activity_type: String,
        /// Opaque entity identifier (zero secrets / zero wallet addresses).
        entity_id: String,
    },
}

/// Single-variant capability scope guaranteeing [`PolicyPauseCapability`] can ONLY disarm/pause.
#[expect(
    clippy::exhaustive_enums,
    reason = "single-variant scope enforcing structural disarm-only invariant (NAT-007)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PauseCapabilityScope {
    /// Strictly transitions an off-chain automation policy to `Paused`. Cannot resume or execute.
    DisarmPauseOnly,
}

/// Operation attempted against a [`PolicyPauseCapability`] verifier (explicitly tests rejection of
/// resume / execution / mandate edits!).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed operation set proving PolicyPauseCapability forbids non-pause calls"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityOperation {
    /// Permitted: transition off-chain policy to `Paused`.
    PausePolicy,
    /// Permanently forbidden for Watch capability tokens.
    ResumePolicy,
    /// Permanently forbidden for Watch capability tokens.
    AuthorizeTransactionExecution,
    /// Permanently forbidden for Watch capability tokens.
    ModifyRiskMandate,
}

/// Revocable, non-EVM, HMAC-authenticated capability allowing Apple Watch **only** to pause an
/// off-chain automation policy for a **single `position_id`** (`1h` default auto-resume, `NAT-007`).
///
/// Structurally **NEVER** cancels an already-broadcast in-flight rescue transaction
/// ([`Self::cancels_in_flight_tx`] is unconditionally `false`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPauseCapability {
    /// Unique capability identifier (used for immediate revocation).
    pub capability_id: String,
    /// Target automation policy ID bound by the HMAC tag.
    pub policy_id: String,
    /// Single target position ID bound by the HMAC tag (wildcards and multi-position lists forbidden).
    #[serde(default)]
    pub position_id: String,
    /// Strictly single-variant disarm-only scope marker.
    pub scope: PauseCapabilityScope,
    /// Monotonic companion-issued nonce.
    pub nonce: u64,
    /// Maximum pause duration (`secs`) authorized by this capability (`<= 86_400`; default `3_600`).
    pub max_pause_ttl_secs: u64,
    /// Expiration timestamp of this capability (Unix ms).
    pub expires_at_unix_ms: u64,
    /// 32-byte HMAC-SHA256 authentication tag over canonical fields.
    pub mac_tag_hex: String,
}

impl PolicyPauseCapability {
    /// Explicit safety guarantee: pausing an automation policy **NEVER** cancels or recalls an
    /// already-broadcast in-flight rescue transaction (recall is a separate on-chain action).
    #[must_use]
    pub const fn cancels_in_flight_tx(&self) -> bool {
        false
    }

    /// Default auto-resume pause duration (`3,600 s` = `1 hour`).
    #[must_use]
    pub const fn default_pause_duration_secs() -> u64 {
        DEFAULT_PAUSE_DURATION_SECS
    }

    /// Returns `true` when `position_id` names strictly one non-wildcard position.
    #[must_use]
    pub fn has_valid_single_position_scope(&self) -> bool {
        is_single_position_id(&self.position_id)
    }
}

/// Zeroizing non-EVM session secret used strictly to mint and verify [`PolicyPauseCapability`].
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PauseCapabilityKey([u8; 32]);

impl core::fmt::Debug for PauseCapabilityKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PauseCapabilityKey([REDACTED])")
    }
}

impl PauseCapabilityKey {
    /// Constructs a capability key from 32 caller-supplied random bytes (never an EVM private key).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Mints a new disarm-only [`PolicyPauseCapability`] scoped to a single `policy_id` and
    /// matching single-position scope (`position_id = policy_id` for backwards compatibility;
    /// prefer [`Self::mint_scoped_pause_capability`] or [`Self::mint_default_pause_capability`]).
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::InvalidCapability`] if IDs are empty/wildcard or `max_pause_ttl_secs`
    /// is out of `[3_600, 86_400]`.
    pub fn mint_pause_capability(
        &self,
        capability_id: &str,
        policy_id: &str,
        nonce: u64,
        max_pause_ttl_secs: u64,
        expires_at_unix_ms: u64,
    ) -> Result<PolicyPauseCapability, WatchError> {
        self.mint_scoped_pause_capability(
            capability_id,
            policy_id,
            policy_id,
            nonce,
            max_pause_ttl_secs,
            expires_at_unix_ms,
        )
    }

    /// Mints a new disarm-only [`PolicyPauseCapability`] with the default `1 hour` (`3,600 s`)
    /// auto-resume duration bound strictly to one `position_id`.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::InvalidCapability`] if any ID is empty or `position_id` is not a
    /// single concrete position identifier.
    pub fn mint_default_pause_capability(
        &self,
        capability_id: &str,
        policy_id: &str,
        position_id: &str,
        nonce: u64,
        expires_at_unix_ms: u64,
    ) -> Result<PolicyPauseCapability, WatchError> {
        self.mint_scoped_pause_capability(
            capability_id,
            policy_id,
            position_id,
            nonce,
            DEFAULT_PAUSE_DURATION_SECS,
            expires_at_unix_ms,
        )
    }

    /// Mints a new disarm-only [`PolicyPauseCapability`] strictly scoped to one `policy_id` and
    /// one concrete `position_id` (wildcards and multi-position lists rejected fail-closed).
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::InvalidCapability`] or [`WatchError::InvalidPauseDuration`].
    pub fn mint_scoped_pause_capability(
        &self,
        capability_id: &str,
        policy_id: &str,
        position_id: &str,
        nonce: u64,
        max_pause_ttl_secs: u64,
        expires_at_unix_ms: u64,
    ) -> Result<PolicyPauseCapability, WatchError> {
        if capability_id.trim().is_empty() || policy_id.trim().is_empty() {
            return Err(WatchError::InvalidCapability(String::from(
                "capability_id and policy_id must be non-empty",
            )));
        }
        if !is_single_position_id(position_id) {
            return Err(WatchError::InvalidCapability(String::from(
                "position_id must identify strictly one concrete position (no wildcards or lists)",
            )));
        }
        if !(MIN_PAUSE_TTL_SECS..=MAX_PAUSE_TTL_SECS).contains(&max_pause_ttl_secs) {
            return Err(WatchError::InvalidPauseDuration {
                requested_secs: max_pause_ttl_secs,
                min_secs: MIN_PAUSE_TTL_SECS,
                max_secs: MAX_PAUSE_TTL_SECS,
            });
        }
        let mac = compute_capability_mac(
            &self.0,
            capability_id,
            policy_id,
            position_id,
            nonce,
            max_pause_ttl_secs,
            expires_at_unix_ms,
        )?;
        Ok(PolicyPauseCapability {
            capability_id: String::from(capability_id),
            policy_id: String::from(policy_id),
            position_id: String::from(position_id),
            scope: PauseCapabilityScope::DisarmPauseOnly,
            nonce,
            max_pause_ttl_secs,
            expires_at_unix_ms,
            mac_tag_hex: hex::encode(mac),
        })
    }
}

/// Companion-side verifier holding the revocation set for [`PolicyPauseCapability`] tokens.
#[derive(Debug)]
pub struct PolicyPauseVerifier {
    key: PauseCapabilityKey,
    revoked_ids: BTreeSet<String>,
}

impl PolicyPauseVerifier {
    /// Creates a new verifier backed by `key` with an empty revocation list.
    #[must_use]
    pub const fn new(key: PauseCapabilityKey) -> Self {
        Self {
            key,
            revoked_ids: BTreeSet::new(),
        }
    }

    /// Immediately revokes `capability_id` so subsequent pause attempts fail closed.
    pub fn revoke(&mut self, capability_id: &str) {
        self.revoked_ids.insert(String::from(capability_id));
    }

    /// Returns `true` if `capability_id` has been revoked.
    #[must_use]
    pub fn is_revoked(&self, capability_id: &str) -> bool {
        self.revoked_ids.contains(capability_id)
    }

    /// Verifies `cap` for `operation` on `target_policy_id` requesting `pause_ttl_secs`.
    ///
    /// Checks single-position scope validity on `cap.position_id`; use
    /// [`Self::verify_for_position`] when enforcing an explicit `target_position_id`.
    ///
    /// # Errors
    ///
    /// Rejects any non-pause operation (`ResumePolicy`, `AuthorizeTransactionExecution`,
    /// `ModifyRiskMandate`), revoked IDs, wildcard/empty `position_id`, policy mismatches, expired
    /// tokens, out-of-range pause durations, or invalid HMAC tags.
    pub fn verify(
        &self,
        cap: &PolicyPauseCapability,
        operation: CapabilityOperation,
        target_policy_id: &str,
        pause_ttl_secs: u64,
        now_unix_ms: u64,
    ) -> Result<(), WatchError> {
        self.verify_for_position(
            cap,
            operation,
            target_policy_id,
            &cap.position_id,
            pause_ttl_secs,
            now_unix_ms,
        )
    }

    /// Verifies `cap` for `operation` strictly bound to both `target_policy_id` AND a single
    /// concrete `target_position_id`.
    ///
    /// # Errors
    ///
    /// Rejects non-pause operations, revoked IDs, empty/wildcard/mismatched `position_id`, policy
    /// mismatches, expired tokens, out-of-range durations, or invalid HMAC tags.
    pub fn verify_for_position(
        &self,
        cap: &PolicyPauseCapability,
        operation: CapabilityOperation,
        target_policy_id: &str,
        target_position_id: &str,
        pause_ttl_secs: u64,
        now_unix_ms: u64,
    ) -> Result<(), WatchError> {
        if operation != CapabilityOperation::PausePolicy {
            return Err(WatchError::OperationForbiddenByDisarmScope { operation });
        }
        let PauseCapabilityScope::DisarmPauseOnly = cap.scope;
        if self.revoked_ids.contains(&cap.capability_id) {
            return Err(WatchError::CapabilityRevoked {
                capability_id: String::from(cap.capability_id.as_str()),
            });
        }
        if !is_single_position_id(&cap.position_id) || !is_single_position_id(target_position_id) {
            return Err(WatchError::InvalidCapability(String::from(
                "position_id must identify strictly one concrete position (no wildcards or lists)",
            )));
        }
        if cap.policy_id != target_policy_id {
            return Err(WatchError::InvalidCapability(format!(
                "capability bound to policy `{}` cannot pause `{target_policy_id}`",
                cap.policy_id
            )));
        }
        if cap.position_id != target_position_id {
            return Err(WatchError::PositionScopeMismatch {
                bound_position_id: String::from(cap.position_id.as_str()),
                target_position_id: String::from(target_position_id),
            });
        }
        if now_unix_ms >= cap.expires_at_unix_ms {
            return Err(WatchError::CapabilityExpired);
        }
        let allowed_max = cap.max_pause_ttl_secs.min(MAX_PAUSE_TTL_SECS);
        if pause_ttl_secs < MIN_PAUSE_TTL_SECS || pause_ttl_secs > allowed_max {
            return Err(WatchError::InvalidPauseDuration {
                requested_secs: pause_ttl_secs,
                min_secs: MIN_PAUSE_TTL_SECS,
                max_secs: allowed_max,
            });
        }
        let provided = hex::decode(cap.mac_tag_hex.trim())
            .map_err(|_| WatchError::InvalidCapability(String::from("malformed MAC hex")))?;
        if provided.len() != 32 {
            return Err(WatchError::InvalidCapability(String::from(
                "invalid MAC length",
            )));
        }
        let expected = compute_capability_mac(
            &self.key.0,
            &cap.capability_id,
            &cap.policy_id,
            &cap.position_id,
            cap.nonce,
            cap.max_pause_ttl_secs,
            cap.expires_at_unix_ms,
        )?;
        if !bool::from(provided.as_slice().ct_eq(&expected)) {
            return Err(WatchError::InvalidCapability(String::from(
                "capability MAC verification failed",
            )));
        }
        Ok(())
    }
}

fn compute_capability_mac(
    key: &[u8; 32],
    capability_id: &str,
    policy_id: &str,
    position_id: &str,
    nonce: u64,
    max_pause_ttl_secs: u64,
    expires_at_unix_ms: u64,
) -> Result<[u8; 32], WatchError> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|_| WatchError::InvalidCapability(String::from("invalid HMAC key")))?;
    mac.update(b"hpm-watch-pause/v2:disarm-only:single-pos:");
    mac.update(
        &u64::try_from(capability_id.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    mac.update(capability_id.as_bytes());
    mac.update(
        &u64::try_from(policy_id.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    mac.update(policy_id.as_bytes());
    mac.update(
        &u64::try_from(position_id.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    mac.update(position_id.as_bytes());
    mac.update(&nonce.to_le_bytes());
    mac.update(&max_pause_ttl_secs.to_le_bytes());
    mac.update(&expires_at_unix_ms.to_le_bytes());
    let out: [u8; 32] = mac.finalize().into_bytes().into();
    Ok(out)
}

/// Errors emitted by `WatchSnapshotV1` encoding/decoding and `PolicyPauseCapability` verification.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed watch companion error taxonomy"
)]
#[derive(Debug, Error, PartialEq, Eq)]
pub enum WatchError {
    /// Serialized `WatchSnapshotV1` exceeded the hard `16,384`-byte ceiling.
    #[error("WatchSnapshotV1 size {actual_bytes} bytes exceeds hard cap of {max_bytes} bytes")]
    WatchSnapshotTooLarge {
        /// Actual serialized byte length.
        actual_bytes: usize,
        /// Hard cap (`16,384`).
        max_bytes: usize,
    },
    /// JSON or binary codec failure.
    #[error("WatchSnapshotV1 codec error: {0}")]
    Codec(String),
    /// Binary checksum or framing mismatch.
    #[error("WatchSnapshotV1 frame integrity error: {0}")]
    FrameIntegrity(String),
    /// Capability token failed format or MAC validation.
    #[error("invalid PolicyPauseCapability: {0}")]
    InvalidCapability(String),
    /// Capability token has been explicitly revoked.
    #[error("PolicyPauseCapability `{capability_id}` has been revoked")]
    CapabilityRevoked {
        /// Revoked capability ID.
        capability_id: String,
    },
    /// Capability token expired.
    #[error("PolicyPauseCapability expired")]
    CapabilityExpired,
    /// Requested pause TTL is outside authorized bounds (`[3600, max_pause_ttl_secs]`).
    #[error("pause TTL {requested_secs}s out of bounds [{min_secs}s, {max_secs}s]")]
    InvalidPauseDuration {
        /// Requested duration.
        requested_secs: u64,
        /// Minimum allowed duration.
        min_secs: u64,
        /// Maximum allowed duration.
        max_secs: u64,
    },
    /// Attempted a forbidden non-pause operation on a disarm-only capability!
    #[error("operation {operation:?} is forbidden on disarm-only PolicyPauseCapability (NAT-007)")]
    OperationForbiddenByDisarmScope {
        /// Forbidden operation attempted.
        operation: CapabilityOperation,
    },
    /// Capability was minted for a different single `position_id`.
    #[error(
        "PolicyPauseCapability bound to position `{bound_position_id}` cannot pause `{target_position_id}`"
    )]
    PositionScopeMismatch {
        /// Position ID embedded in the signed capability.
        bound_position_id: String,
        /// Target position ID requested by the caller.
        target_position_id: String,
    },
}

/// Strictly conservative lower bound on the compact JSON byte length of `snapshot`.
///
/// Exact minimal serialized lengths:
/// - Empty-string `WatchSnapshotV1` with `privacy_redacted: true`, `Some(0)`/`Some("")` optionals,
///   0 alerts, and 0 sagas: `346` bytes.
/// - Minimal `WatchAlertSummary` (`avoided_loss_bps: Some(0)`, `acknowledged: true`, empty strings):
///   `104` bytes (plus commas between entries).
/// - Minimal `WatchSagaSummary` (empty strings, zero integers): `107` bytes.
/// - Every UTF-8 byte of a string serializes to at least 1 byte in JSON.
///
/// Because this bound never overestimates, whenever `min_json_bytes_lower_bound(self) > 16,384`,
/// the unpruned snapshot is guaranteed to exceed [`WATCH_SNAPSHOT_MAX_BYTES`] and skips directly
/// to pruning without allocating or scanning the oversized alert/saga collections.
#[inline]
const fn min_json_bytes_lower_bound(snapshot: &WatchSnapshotV1) -> usize {
    const ROOT_MIN_BYTES: usize = 346;
    const ALERT_MIN_BYTES: usize = 104;
    const SAGA_MIN_BYTES: usize = 107;
    ROOT_MIN_BYTES
        .saturating_add(snapshot.base_currency.len())
        .saturating_add(snapshot.net_realizable_display.len())
        .saturating_add(snapshot.delta_24h_display.len())
        .saturating_add(snapshot.sentinel_summary.len())
        .saturating_add(snapshot.active_alerts.len().saturating_mul(ALERT_MIN_BYTES))
        .saturating_add(snapshot.active_sagas.len().saturating_mul(SAGA_MIN_BYTES))
}

/// Provable upper bound on the compact JSON byte length of `snapshot`.
#[inline]
fn max_json_bytes_upper_bound(snapshot: &WatchSnapshotV1) -> usize {
    const ROOT_OVERHEAD: usize = 512;
    const ALERT_OVERHEAD: usize = 160;
    const SAGA_OVERHEAD: usize = 160;
    let mut sum = ROOT_OVERHEAD
        .saturating_add(snapshot.base_currency.len().saturating_mul(6))
        .saturating_add(snapshot.net_realizable_display.len().saturating_mul(6))
        .saturating_add(snapshot.delta_24h_display.len().saturating_mul(6))
        .saturating_add(snapshot.sentinel_summary.len().saturating_mul(6))
        .saturating_add(
            snapshot
                .active_signing_digest_tail
                .as_deref()
                .map_or(0, |s| s.len().saturating_mul(6)),
        );
    for a in &snapshot.active_alerts {
        sum = sum
            .saturating_add(ALERT_OVERHEAD)
            .saturating_add(a.event_id.len().saturating_mul(6))
            .saturating_add(a.chain_label.len().saturating_mul(6))
            .saturating_add(a.trigger_kind.len().saturating_mul(6));
    }
    for s in &snapshot.active_sagas {
        sum = sum
            .saturating_add(SAGA_OVERHEAD)
            .saturating_add(s.saga_id_short.len().saturating_mul(6))
            .saturating_add(s.route_label.len().saturating_mul(6))
            .saturating_add(s.phase_label.len().saturating_mul(6))
            .saturating_add(s.confirmations_text.len().saturating_mul(6));
    }
    sum
}

const ALERT_FIXED_JSON_BYTES: usize = 92;
const SAGA_FIXED_JSON_BYTES: usize = 97;
const SNAPSHOT_FIXED_JSON_BYTES: usize = 325;

#[inline]
const fn hex_nibble_lower(nibble: u8) -> u8 {
    let n = nibble & 0x0f;
    if n < 10 {
        b'0'.wrapping_add(n)
    } else {
        b'a'.wrapping_add(n.wrapping_sub(10))
    }
}

#[inline]
const fn dec_len_u64(n: u64) -> usize {
    if n < 10_000_000_000 {
        if n < 100_000 {
            if n < 100 {
                if n < 10 { 1 } else { 2 }
            } else if n < 1_000 {
                3
            } else if n < 10_000 {
                4
            } else {
                5
            }
        } else if n < 10_000_000 {
            if n < 1_000_000 { 6 } else { 7 }
        } else if n < 100_000_000 {
            8
        } else if n < 1_000_000_000 {
            9
        } else {
            10
        }
    } else if n < 1_000_000_000_000_000 {
        if n < 1_000_000_000_000 {
            if n < 100_000_000_000 { 11 } else { 12 }
        } else if n < 10_000_000_000_000 {
            13
        } else if n < 100_000_000_000_000 {
            14
        } else {
            15
        }
    } else if n < 100_000_000_000_000_000 {
        if n < 10_000_000_000_000_000 { 16 } else { 17 }
    } else if n < 1_000_000_000_000_000_000 {
        18
    } else if n < 10_000_000_000_000_000_000 {
        19
    } else {
        20
    }
}

#[inline]
const fn word_needs_json_escape(w: u64) -> bool {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    const SP: u64 = 0x2020_2020_2020_2020;
    const QUOTE: u64 = 0x2222_2222_2222_2222;
    const SLASH: u64 = 0x5c5c_5c5c_5c5c_5c5c;
    let lt_space = w.wrapping_sub(SP) & !w & HI;
    let xq = w ^ QUOTE;
    let has_quote = xq.wrapping_sub(LO) & !xq & HI;
    let xs = w ^ SLASH;
    let has_slash = xs.wrapping_sub(LO) & !xs & HI;
    (lt_space | has_quote | has_slash) != 0
}

#[inline]
fn bytes_need_json_escape(bytes: &[u8]) -> bool {
    let (chunks, rem) = bytes.as_chunks::<8>();
    for &arr in chunks {
        if word_needs_json_escape(u64::from_ne_bytes(arr)) {
            return true;
        }
    }
    rem.iter().any(|&b| b < 0x20 || b == b'"' || b == b'\\')
}

#[cold]
fn escaped_extra_bytes(bytes: &[u8]) -> usize {
    let mut extra = 0usize;
    for &b in bytes {
        if b < 0x20 || b == b'"' || b == b'\\' {
            let add = match b {
                0x08 | 0x09 | 0x0A | 0x0C | 0x0D | b'"' | b'\\' => 1usize,
                _ => 5usize,
            };
            extra = extra.saturating_add(add);
        }
    }
    extra
}

#[inline]
fn json_str_len(s: &str) -> usize {
    let bytes = s.as_bytes();
    let mut len = 2usize.saturating_add(bytes.len());
    let (chunks, rem) = bytes.as_chunks::<8>();
    for &arr in chunks {
        if word_needs_json_escape(u64::from_ne_bytes(arr)) {
            len = len.saturating_add(escaped_extra_bytes(&arr));
        }
    }
    if rem.iter().any(|&b| b < 0x20 || b == b'"' || b == b'\\') {
        len = len.saturating_add(escaped_extra_bytes(rem));
    }
    len
}

#[inline]
fn json_str_len_up_to(s: &str, max_len: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut len = 2usize.saturating_add(bytes.len());
    if len > max_len {
        return None;
    }
    let (chunks, rem) = bytes.as_chunks::<8>();
    for &arr in chunks {
        if word_needs_json_escape(u64::from_ne_bytes(arr)) {
            len = len.saturating_add(escaped_extra_bytes(&arr));
            if len > max_len {
                return None;
            }
        }
    }
    if rem.iter().any(|&b| b < 0x20 || b == b'"' || b == b'\\') {
        len = len.saturating_add(escaped_extra_bytes(rem));
        if len > max_len {
            return None;
        }
    }
    Some(len)
}

#[inline]
fn write_u64_dec(out: &mut Vec<u8>, mut n: u64) {
    if n < 10 {
        out.push(b'0'.wrapping_add(u8::try_from(n).unwrap_or(0)));
        return;
    }
    let mut digits = [0u8; 20];
    let mut pos = digits.len();
    while n > 0 {
        pos = pos.saturating_sub(1);
        let rem = u8::try_from(n % 10).unwrap_or(0);
        if let Some(slot) = digits.get_mut(pos) {
            *slot = b'0'.wrapping_add(rem);
        }
        n /= 10;
    }
    if let Some(slice) = digits.get(pos..) {
        out.extend_from_slice(slice);
    }
}

#[inline]
fn write_opt_u64_json(out: &mut Vec<u8>, value: Option<u64>) {
    match value {
        Some(v) => write_u64_dec(out, v),
        None => out.extend_from_slice(b"null"),
    }
}

#[inline]
fn write_json_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    out.push(b'"');
    if !bytes_need_json_escape(bytes) {
        out.extend_from_slice(bytes);
        out.push(b'"');
        return;
    }
    write_json_str_escaped(out, bytes);
    out.push(b'"');
}

#[cold]
fn write_json_str_escaped(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut start = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if b < 0x20 || b == b'"' || b == b'\\' {
            if idx > start
                && let Some(chunk) = bytes.get(start..idx)
            {
                out.extend_from_slice(chunk);
            }
            match b {
                0x08 => out.extend_from_slice(b"\\b"),
                0x09 => out.extend_from_slice(b"\\t"),
                0x0A => out.extend_from_slice(b"\\n"),
                0x0C => out.extend_from_slice(b"\\f"),
                0x0D => out.extend_from_slice(b"\\r"),
                b'"' => out.extend_from_slice(b"\\\""),
                b'\\' => out.extend_from_slice(b"\\\\"),
                _ => out.extend_from_slice(&[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    hex_nibble_lower(b >> 4),
                    hex_nibble_lower(b),
                ]),
            }
            start = idx.saturating_add(1);
        }
    }
    if start < bytes.len()
        && let Some(tail) = bytes.get(start..)
    {
        out.extend_from_slice(tail);
    }
}

#[inline]
fn write_opt_json_str(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(s) => write_json_str(out, s),
        None => out.extend_from_slice(b"null"),
    }
}

#[derive(Clone, Copy)]
struct BorrowedWatchAlert<'a> {
    event_id: &'a str,
    chain_label: &'a str,
    trigger_kind: &'a str,
    severity: u8,
    avoided_loss_bps: Option<u32>,
    acknowledged: bool,
}

impl<'a> BorrowedWatchAlert<'a> {
    const EMPTY: Self = Self {
        event_id: "",
        chain_label: "",
        trigger_kind: "",
        severity: 0,
        avoided_loss_bps: None,
        acknowledged: false,
    };

    #[inline]
    const fn from_owned(alert: &'a WatchAlertSummary) -> Self {
        let WatchAlertSummary {
            event_id,
            chain_label,
            trigger_kind,
            severity,
            avoided_loss_bps,
            acknowledged,
        } = alert;
        Self {
            event_id: event_id.as_str(),
            chain_label: chain_label.as_str(),
            trigger_kind: trigger_kind.as_str(),
            severity: *severity,
            avoided_loss_bps: *avoided_loss_bps,
            acknowledged: *acknowledged,
        }
    }

    #[inline]
    fn from_pruned(alert: &'a WatchAlertSummary) -> Self {
        let WatchAlertSummary {
            event_id,
            chain_label,
            trigger_kind,
            severity,
            avoided_loss_bps,
            acknowledged,
        } = alert;
        Self {
            event_id: truncate_str(event_id, 48),
            chain_label: truncate_str(chain_label, 16),
            trigger_kind: truncate_str(trigger_kind, 48),
            severity: *severity,
            avoided_loss_bps: *avoided_loss_bps,
            acknowledged: *acknowledged,
        }
    }

    #[inline]
    fn exact_json_len(self) -> usize {
        let Self {
            event_id,
            chain_label,
            trigger_kind,
            severity,
            avoided_loss_bps,
            acknowledged,
        } = self;
        ALERT_FIXED_JSON_BYTES
            .saturating_add(json_str_len(event_id))
            .saturating_add(json_str_len(chain_label))
            .saturating_add(json_str_len(trigger_kind))
            .saturating_add(dec_len_u64(u64::from(severity)))
            .saturating_add(avoided_loss_bps.map_or(4, |v| dec_len_u64(u64::from(v))))
            .saturating_add(if acknowledged { 4 } else { 5 })
    }

    #[inline]
    fn write_json(self, out: &mut Vec<u8>) {
        let Self {
            event_id,
            chain_label,
            trigger_kind,
            severity,
            avoided_loss_bps,
            acknowledged,
        } = self;
        out.extend_from_slice(br#"{"event_id":"#);
        write_json_str(out, event_id);
        out.extend_from_slice(br#","chain_label":"#);
        write_json_str(out, chain_label);
        out.extend_from_slice(br#","trigger_kind":"#);
        write_json_str(out, trigger_kind);
        out.extend_from_slice(br#","severity":"#);
        write_u64_dec(out, u64::from(severity));
        out.extend_from_slice(br#","avoided_loss_bps":"#);
        write_opt_u64_json(out, avoided_loss_bps.map(u64::from));
        out.extend_from_slice(br#","acknowledged":"#);
        out.extend_from_slice(if acknowledged { b"true" } else { b"false" });
        out.push(b'}');
    }
}

#[derive(Clone, Copy)]
struct BorrowedWatchSaga<'a> {
    saga_id_short: &'a str,
    route_label: &'a str,
    phase_index: u8,
    phase_label: &'a str,
    eta_secs: u64,
    confirmations_text: &'a str,
}

impl<'a> BorrowedWatchSaga<'a> {
    const EMPTY: Self = Self {
        saga_id_short: "",
        route_label: "",
        phase_index: 0,
        phase_label: "",
        eta_secs: 0,
        confirmations_text: "",
    };

    #[inline]
    const fn from_owned(saga: &'a WatchSagaSummary) -> Self {
        let WatchSagaSummary {
            saga_id_short,
            route_label,
            phase_index,
            phase_label,
            eta_secs,
            confirmations_text,
        } = saga;
        Self {
            saga_id_short: saga_id_short.as_str(),
            route_label: route_label.as_str(),
            phase_index: *phase_index,
            phase_label: phase_label.as_str(),
            eta_secs: *eta_secs,
            confirmations_text: confirmations_text.as_str(),
        }
    }

    #[inline]
    fn from_pruned(saga: &'a WatchSagaSummary) -> Self {
        let WatchSagaSummary {
            saga_id_short,
            route_label,
            phase_index,
            phase_label,
            eta_secs,
            confirmations_text,
        } = saga;
        Self {
            saga_id_short: truncate_str(saga_id_short, 12),
            route_label: truncate_str(route_label, 40),
            phase_index: *phase_index,
            phase_label: truncate_str(phase_label, 32),
            eta_secs: *eta_secs,
            confirmations_text: truncate_str(confirmations_text, 16),
        }
    }

    #[inline]
    fn exact_json_len(self) -> usize {
        let Self {
            saga_id_short,
            route_label,
            phase_index,
            phase_label,
            eta_secs,
            confirmations_text,
        } = self;
        SAGA_FIXED_JSON_BYTES
            .saturating_add(json_str_len(saga_id_short))
            .saturating_add(json_str_len(route_label))
            .saturating_add(dec_len_u64(u64::from(phase_index)))
            .saturating_add(json_str_len(phase_label))
            .saturating_add(dec_len_u64(eta_secs))
            .saturating_add(json_str_len(confirmations_text))
    }

    #[inline]
    fn write_json(self, out: &mut Vec<u8>) {
        let Self {
            saga_id_short,
            route_label,
            phase_index,
            phase_label,
            eta_secs,
            confirmations_text,
        } = self;
        out.extend_from_slice(br#"{"saga_id_short":"#);
        write_json_str(out, saga_id_short);
        out.extend_from_slice(br#","route_label":"#);
        write_json_str(out, route_label);
        out.extend_from_slice(br#","phase_index":"#);
        write_u64_dec(out, u64::from(phase_index));
        out.extend_from_slice(br#","phase_label":"#);
        write_json_str(out, phase_label);
        out.extend_from_slice(br#","eta_secs":"#);
        write_u64_dec(out, eta_secs);
        out.extend_from_slice(br#","confirmations_text":"#);
        write_json_str(out, confirmations_text);
        out.push(b'}');
    }
}

struct BorrowedSnapshotHeader<'a> {
    schema_version: u16,
    generated_at_unix_ms: u64,
    stale_after_unix_ms: u64,
    privacy_redacted: bool,
    base_currency: &'a str,
    net_realizable_display: &'a str,
    delta_24h_display: &'a str,
    exit_gap_bps: u32,
    min_health_factor_bps: Option<u32>,
    sentinel_severity: u8,
    sentinel_summary: &'a str,
    active_signing_digest_tail: Option<&'a str>,
    pause_capability_nonce: Option<u64>,
}

impl<'a> BorrowedSnapshotHeader<'a> {
    #[inline]
    fn from_owned(snapshot: &'a WatchSnapshotV1) -> Self {
        let WatchSnapshotV1 {
            schema_version,
            generated_at_unix_ms,
            stale_after_unix_ms,
            privacy_redacted,
            base_currency,
            net_realizable_display,
            delta_24h_display,
            exit_gap_bps,
            min_health_factor_bps,
            sentinel_severity,
            sentinel_summary,
            active_alerts: _,
            active_sagas: _,
            active_signing_digest_tail,
            pause_capability_nonce,
        } = snapshot;
        Self {
            schema_version: *schema_version,
            generated_at_unix_ms: *generated_at_unix_ms,
            stale_after_unix_ms: *stale_after_unix_ms,
            privacy_redacted: *privacy_redacted,
            base_currency: base_currency.as_str(),
            net_realizable_display: net_realizable_display.as_str(),
            delta_24h_display: delta_24h_display.as_str(),
            exit_gap_bps: *exit_gap_bps,
            min_health_factor_bps: *min_health_factor_bps,
            sentinel_severity: *sentinel_severity,
            sentinel_summary: sentinel_summary.as_str(),
            active_signing_digest_tail: active_signing_digest_tail.as_deref(),
            pause_capability_nonce: *pause_capability_nonce,
        }
    }

    #[inline]
    fn from_pruned(snapshot: &'a WatchSnapshotV1) -> Self {
        let WatchSnapshotV1 {
            schema_version,
            generated_at_unix_ms,
            stale_after_unix_ms,
            privacy_redacted,
            base_currency,
            net_realizable_display,
            delta_24h_display,
            exit_gap_bps,
            min_health_factor_bps,
            sentinel_severity,
            sentinel_summary,
            active_alerts: _,
            active_sagas: _,
            active_signing_digest_tail,
            pause_capability_nonce,
        } = snapshot;
        Self {
            schema_version: *schema_version,
            generated_at_unix_ms: *generated_at_unix_ms,
            stale_after_unix_ms: *stale_after_unix_ms,
            privacy_redacted: *privacy_redacted,
            base_currency: truncate_str(base_currency, 16),
            net_realizable_display: truncate_str(net_realizable_display, 48),
            delta_24h_display: truncate_str(delta_24h_display, 48),
            exit_gap_bps: *exit_gap_bps,
            min_health_factor_bps: *min_health_factor_bps,
            sentinel_severity: *sentinel_severity,
            sentinel_summary: truncate_str(sentinel_summary, WATCH_MAX_SUMMARY_CHARS),
            active_signing_digest_tail: active_signing_digest_tail
                .as_deref()
                .map(|t| truncate_str(t, 12)),
            pause_capability_nonce: *pause_capability_nonce,
        }
    }

    #[inline]
    fn exact_json_len(&self) -> usize {
        let Self {
            schema_version,
            generated_at_unix_ms,
            stale_after_unix_ms,
            privacy_redacted,
            base_currency,
            net_realizable_display,
            delta_24h_display,
            exit_gap_bps,
            min_health_factor_bps,
            sentinel_severity,
            sentinel_summary,
            active_signing_digest_tail,
            pause_capability_nonce,
        } = self;
        SNAPSHOT_FIXED_JSON_BYTES
            .saturating_add(dec_len_u64(u64::from(*schema_version)))
            .saturating_add(dec_len_u64(*generated_at_unix_ms))
            .saturating_add(dec_len_u64(*stale_after_unix_ms))
            .saturating_add(if *privacy_redacted { 4 } else { 5 })
            .saturating_add(json_str_len(base_currency))
            .saturating_add(json_str_len(net_realizable_display))
            .saturating_add(json_str_len(delta_24h_display))
            .saturating_add(dec_len_u64(u64::from(*exit_gap_bps)))
            .saturating_add(min_health_factor_bps.map_or(4, |v| dec_len_u64(u64::from(v))))
            .saturating_add(dec_len_u64(u64::from(*sentinel_severity)))
            .saturating_add(json_str_len(sentinel_summary))
            .saturating_add(active_signing_digest_tail.map_or(4, json_str_len))
            .saturating_add(pause_capability_nonce.map_or(4, dec_len_u64))
    }

    #[inline]
    fn write_prefix_before_alerts(&self, out: &mut Vec<u8>) {
        let Self {
            schema_version,
            generated_at_unix_ms,
            stale_after_unix_ms,
            privacy_redacted,
            base_currency,
            net_realizable_display,
            delta_24h_display,
            exit_gap_bps,
            min_health_factor_bps,
            sentinel_severity,
            sentinel_summary,
            active_signing_digest_tail: _,
            pause_capability_nonce: _,
        } = self;
        out.extend_from_slice(br#"{"schema_version":"#);
        write_u64_dec(out, u64::from(*schema_version));
        out.extend_from_slice(br#","generated_at_unix_ms":"#);
        write_u64_dec(out, *generated_at_unix_ms);
        out.extend_from_slice(br#","stale_after_unix_ms":"#);
        write_u64_dec(out, *stale_after_unix_ms);
        out.extend_from_slice(br#","privacy_redacted":"#);
        out.extend_from_slice(if *privacy_redacted { b"true" } else { b"false" });
        out.extend_from_slice(br#","base_currency":"#);
        write_json_str(out, base_currency);
        out.extend_from_slice(br#","net_realizable_display":"#);
        write_json_str(out, net_realizable_display);
        out.extend_from_slice(br#","delta_24h_display":"#);
        write_json_str(out, delta_24h_display);
        out.extend_from_slice(br#","exit_gap_bps":"#);
        write_u64_dec(out, u64::from(*exit_gap_bps));
        out.extend_from_slice(br#","min_health_factor_bps":"#);
        write_opt_u64_json(out, min_health_factor_bps.map(u64::from));
        out.extend_from_slice(br#","sentinel_severity":"#);
        write_u64_dec(out, u64::from(*sentinel_severity));
        out.extend_from_slice(br#","sentinel_summary":"#);
        write_json_str(out, sentinel_summary);
        out.extend_from_slice(br#","active_alerts":["#);
    }

    #[inline]
    fn write_suffix_after_sagas(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(br#"],"active_signing_digest_tail":"#);
        write_opt_json_str(out, self.active_signing_digest_tail);
        out.extend_from_slice(br#","pause_capability_nonce":"#);
        write_opt_u64_json(out, self.pause_capability_nonce);
        out.push(b'}');
    }
}

/// Computes the exact compact JSON byte length of `snapshot` without allocating.
#[inline]
fn exact_json_len(snapshot: &WatchSnapshotV1) -> usize {
    let mut len = BorrowedSnapshotHeader::from_owned(snapshot).exact_json_len();
    for (idx, alert) in snapshot.active_alerts.iter().enumerate() {
        if idx > 0 {
            len = len.saturating_add(1);
        }
        len = len.saturating_add(BorrowedWatchAlert::from_owned(alert).exact_json_len());
    }
    for (idx, saga) in snapshot.active_sagas.iter().enumerate() {
        if idx > 0 {
            len = len.saturating_add(1);
        }
        len = len.saturating_add(BorrowedWatchSaga::from_owned(saga).exact_json_len());
    }
    len
}

/// Fast non-scanning byte-length hint assuming unescaped ASCII strings (exact when no escapes).
#[inline]
fn unescaped_json_len_hint(snapshot: &WatchSnapshotV1) -> usize {
    let mut len = 400usize
        .saturating_add(snapshot.base_currency.len())
        .saturating_add(snapshot.net_realizable_display.len())
        .saturating_add(snapshot.delta_24h_display.len())
        .saturating_add(snapshot.sentinel_summary.len())
        .saturating_add(
            snapshot
                .active_signing_digest_tail
                .as_deref()
                .map_or(0, str::len),
        );
    for a in &snapshot.active_alerts {
        len = len
            .saturating_add(120)
            .saturating_add(a.event_id.len())
            .saturating_add(a.chain_label.len())
            .saturating_add(a.trigger_kind.len());
    }
    for s in &snapshot.active_sagas {
        len = len
            .saturating_add(128)
            .saturating_add(s.saga_id_short.len())
            .saturating_add(s.route_label.len())
            .saturating_add(s.phase_label.len())
            .saturating_add(s.confirmations_text.len());
    }
    len
}

/// Computes exact compact JSON byte length while it remains `<= limit`, returning `None`
/// immediately upon crossing `limit` (including mid-string on control-char floods).
#[inline]
fn exact_json_len_up_to(snapshot: &WatchSnapshotV1, limit: usize) -> Option<usize> {
    let header = BorrowedSnapshotHeader::from_owned(snapshot);
    let mut len = SNAPSHOT_FIXED_JSON_BYTES
        .saturating_add(dec_len_u64(u64::from(header.schema_version)))
        .saturating_add(dec_len_u64(header.generated_at_unix_ms))
        .saturating_add(dec_len_u64(header.stale_after_unix_ms))
        .saturating_add(if header.privacy_redacted { 4 } else { 5 })
        .saturating_add(dec_len_u64(u64::from(header.exit_gap_bps)))
        .saturating_add(
            header
                .min_health_factor_bps
                .map_or(4, |v| dec_len_u64(u64::from(v))),
        )
        .saturating_add(dec_len_u64(u64::from(header.sentinel_severity)))
        .saturating_add(header.pause_capability_nonce.map_or(4, dec_len_u64));
    if len > limit {
        return None;
    }
    for field in [
        header.base_currency,
        header.net_realizable_display,
        header.delta_24h_display,
        header.sentinel_summary,
    ] {
        len = len.saturating_add(json_str_len_up_to(field, limit.saturating_sub(len))?);
    }
    len = len.saturating_add(match header.active_signing_digest_tail {
        Some(tail) => json_str_len_up_to(tail, limit.saturating_sub(len))?,
        None => 4,
    });
    if len > limit {
        return None;
    }
    for (idx, alert) in snapshot.active_alerts.iter().enumerate() {
        if idx > 0 {
            len = len.saturating_add(1);
        }
        len = len.saturating_add(BorrowedWatchAlert::from_owned(alert).exact_json_len());
        if len > limit {
            return None;
        }
    }
    for (idx, saga) in snapshot.active_sagas.iter().enumerate() {
        if idx > 0 {
            len = len.saturating_add(1);
        }
        len = len.saturating_add(BorrowedWatchSaga::from_owned(saga).exact_json_len());
        if len > limit {
            return None;
        }
    }
    Some(len)
}

/// Writes `snapshot` directly as compact RFC 8259 JSON matching `serde_json::to_vec` byte-for-byte.
fn write_watch_snapshot_json(snapshot: &WatchSnapshotV1, out: &mut Vec<u8>) {
    let header = BorrowedSnapshotHeader::from_owned(snapshot);
    header.write_prefix_before_alerts(out);
    for (idx, alert) in snapshot.active_alerts.iter().enumerate() {
        if idx > 0 {
            out.push(b',');
        }
        BorrowedWatchAlert::from_owned(alert).write_json(out);
    }
    out.extend_from_slice(br#"],"active_sagas":["#);
    for (idx, saga) in snapshot.active_sagas.iter().enumerate() {
        if idx > 0 {
            out.push(b',');
        }
        BorrowedWatchSaga::from_owned(saga).write_json(out);
    }
    header.write_suffix_after_sagas(out);
}

impl WatchSnapshotV1 {
    /// Encodes this snapshot as compact JSON, failing closed with
    /// [`WatchError::WatchSnapshotTooLarge`] if the output exceeds `16,384` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::WatchSnapshotTooLarge`] or [`WatchError::Codec`].
    pub fn encode_json_strict(&self) -> Result<Vec<u8>, WatchError> {
        if min_json_bytes_lower_bound(self) > WATCH_SNAPSHOT_MAX_BYTES {
            return Err(WatchError::WatchSnapshotTooLarge {
                actual_bytes: exact_json_len(self),
                max_bytes: WATCH_SNAPSHOT_MAX_BYTES,
            });
        }
        let cap = if max_json_bytes_upper_bound(self) <= WATCH_SNAPSHOT_MAX_BYTES {
            unescaped_json_len_hint(self)
        } else {
            let exact_len = exact_json_len(self);
            if exact_len > WATCH_SNAPSHOT_MAX_BYTES {
                return Err(WatchError::WatchSnapshotTooLarge {
                    actual_bytes: exact_len,
                    max_bytes: WATCH_SNAPSHOT_MAX_BYTES,
                });
            }
            exact_len
        };
        let mut bytes = Vec::with_capacity(cap);
        write_watch_snapshot_json(self, &mut bytes);
        if bytes.len() > WATCH_SNAPSHOT_MAX_BYTES {
            return Err(WatchError::WatchSnapshotTooLarge {
                actual_bytes: bytes.len(),
                max_bytes: WATCH_SNAPSHOT_MAX_BYTES,
            });
        }
        Ok(bytes)
    }

    /// Deterministically prunes summaries/alerts/sagas to fit within `16,384` bytes and encodes as
    /// compact JSON, still failing closed if minimal required fields exceed the hard cap.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::WatchSnapshotTooLarge`] if even a pruned snapshot exceeds `16,384` bytes.
    pub fn encode_json_pruned(&self) -> Result<Vec<u8>, WatchError> {
        if min_json_bytes_lower_bound(self) <= WATCH_SNAPSHOT_MAX_BYTES {
            if max_json_bytes_upper_bound(self) <= WATCH_SNAPSHOT_MAX_BYTES {
                let mut fast_buf = Vec::with_capacity(unescaped_json_len_hint(self));
                write_watch_snapshot_json(self, &mut fast_buf);
                return Ok(fast_buf);
            }
            if let Some(exact_len) = exact_json_len_up_to(self, WATCH_SNAPSHOT_MAX_BYTES) {
                let mut fast_buf = Vec::with_capacity(exact_len);
                write_watch_snapshot_json(self, &mut fast_buf);
                return Ok(fast_buf);
            }
        }

        // Stack-resident zero-copy pruned view: single-pass write without intermediate Strings.
        // Because pruned field char caps bound the worst-case escaped output well below 16 KiB
        // (max ~6.9 KiB with 4 alerts + 3 sagas), the single-pass write succeeds immediately
        // without a separate pre-scan pass.
        let header = BorrowedSnapshotHeader::from_pruned(self);
        let mut alerts = [BorrowedWatchAlert::EMPTY; WATCH_MAX_ALERTS];
        let mut alerts_len = 0usize;
        let mut est_cap = 400usize
            .saturating_add(header.base_currency.len())
            .saturating_add(header.net_realizable_display.len())
            .saturating_add(header.delta_24h_display.len())
            .saturating_add(header.sentinel_summary.len())
            .saturating_add(header.active_signing_digest_tail.map_or(0, str::len));
        for alert in self.active_alerts.iter().take(WATCH_MAX_ALERTS) {
            let borrowed = BorrowedWatchAlert::from_pruned(alert);
            est_cap = est_cap
                .saturating_add(120)
                .saturating_add(borrowed.event_id.len())
                .saturating_add(borrowed.chain_label.len())
                .saturating_add(borrowed.trigger_kind.len());
            if let Some(slot) = alerts.get_mut(alerts_len) {
                *slot = borrowed;
            }
            alerts_len = alerts_len.saturating_add(1);
        }

        let mut sagas = [BorrowedWatchSaga::EMPTY; WATCH_MAX_SAGAS];
        let mut sagas_len = 0usize;
        for saga in self.active_sagas.iter().take(WATCH_MAX_SAGAS) {
            let borrowed = BorrowedWatchSaga::from_pruned(saga);
            est_cap = est_cap
                .saturating_add(128)
                .saturating_add(borrowed.saga_id_short.len())
                .saturating_add(borrowed.route_label.len())
                .saturating_add(borrowed.phase_label.len())
                .saturating_add(borrowed.confirmations_text.len());
            if let Some(slot) = sagas.get_mut(sagas_len) {
                *slot = borrowed;
            }
            sagas_len = sagas_len.saturating_add(1);
        }

        let mut buf = Vec::with_capacity(est_cap.min(WATCH_SNAPSHOT_MAX_BYTES));
        loop {
            buf.clear();
            header.write_prefix_before_alerts(&mut buf);
            for (idx, alert) in alerts.iter().take(alerts_len).enumerate() {
                if idx > 0 {
                    buf.push(b',');
                }
                alert.write_json(&mut buf);
            }
            buf.extend_from_slice(br#"],"active_sagas":["#);
            for (idx, saga) in sagas.iter().take(sagas_len).enumerate() {
                if idx > 0 {
                    buf.push(b',');
                }
                saga.write_json(&mut buf);
            }
            header.write_suffix_after_sagas(&mut buf);
            if buf.len() <= WATCH_SNAPSHOT_MAX_BYTES {
                return Ok(buf);
            }
            if sagas_len > 0 {
                sagas_len = sagas_len.saturating_sub(1);
            } else if alerts_len > 0 {
                alerts_len = alerts_len.saturating_sub(1);
            } else {
                return Err(WatchError::WatchSnapshotTooLarge {
                    actual_bytes: buf.len(),
                    max_bytes: WATCH_SNAPSHOT_MAX_BYTES,
                });
            }
        }
    }

    /// Encodes this snapshot into the compact tagged binary frame (`HPMW` + version + length +
    /// JSON body + 4-byte BLAKE3 checksum) enforcing total frame size `<= 16,384` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::WatchSnapshotTooLarge`] or [`WatchError::Codec`].
    pub fn encode_binary(&self) -> Result<Vec<u8>, WatchError> {
        let max_payload = WATCH_SNAPSHOT_MAX_BYTES
            .saturating_sub(WATCH_BIN_HEADER_LEN)
            .saturating_sub(WATCH_BIN_CHECKSUM_LEN);
        if min_json_bytes_lower_bound(self) > max_payload {
            let total_len = WATCH_BIN_HEADER_LEN
                .saturating_add(exact_json_len(self))
                .saturating_add(WATCH_BIN_CHECKSUM_LEN);
            return Err(WatchError::WatchSnapshotTooLarge {
                actual_bytes: total_len,
                max_bytes: WATCH_SNAPSHOT_MAX_BYTES,
            });
        }
        let est_payload = if max_json_bytes_upper_bound(self) <= max_payload {
            unescaped_json_len_hint(self)
        } else {
            let payload_len = exact_json_len(self);
            let total_len = WATCH_BIN_HEADER_LEN
                .saturating_add(payload_len)
                .saturating_add(WATCH_BIN_CHECKSUM_LEN);
            if total_len > WATCH_SNAPSHOT_MAX_BYTES {
                return Err(WatchError::WatchSnapshotTooLarge {
                    actual_bytes: total_len,
                    max_bytes: WATCH_SNAPSHOT_MAX_BYTES,
                });
            }
            payload_len
        };
        let mut frame = Vec::with_capacity(
            WATCH_BIN_HEADER_LEN
                .saturating_add(est_payload)
                .saturating_add(WATCH_BIN_CHECKSUM_LEN),
        );
        frame.extend_from_slice(&WATCH_BIN_MAGIC);
        frame.extend_from_slice(&self.schema_version.to_le_bytes());
        frame.extend_from_slice(&[0u8; 4]);
        write_watch_snapshot_json(self, &mut frame);
        let payload_len = frame.len().saturating_sub(WATCH_BIN_HEADER_LEN);
        let total_len = WATCH_BIN_HEADER_LEN
            .saturating_add(payload_len)
            .saturating_add(WATCH_BIN_CHECKSUM_LEN);
        if total_len > WATCH_SNAPSHOT_MAX_BYTES {
            return Err(WatchError::WatchSnapshotTooLarge {
                actual_bytes: total_len,
                max_bytes: WATCH_SNAPSHOT_MAX_BYTES,
            });
        }
        let payload_len_u32 = u32::try_from(payload_len)
            .map_err(|_| WatchError::Codec(String::from("payload length exceeds u32")))?;
        if let Some(len_slot) = frame.get_mut(6..10) {
            len_slot.copy_from_slice(&payload_len_u32.to_le_bytes());
        }
        let digest = blake3::hash(&frame);
        let tag = digest
            .as_bytes()
            .get(..WATCH_BIN_CHECKSUM_LEN)
            .ok_or_else(|| WatchError::FrameIntegrity(String::from("failed deriving checksum")))?;
        frame.extend_from_slice(tag);
        Ok(frame)
    }

    /// Decodes and integrity-checks a compact tagged binary frame produced by [`Self::encode_binary`].
    ///
    /// # Errors
    ///
    /// Rejects frames `> 16,384` bytes, bad magic, unsupported schema version, truncated body, or
    /// mismatched BLAKE3 checksum.
    pub fn decode_binary(frame: &[u8]) -> Result<Self, WatchError> {
        if frame.len() > WATCH_SNAPSHOT_MAX_BYTES {
            return Err(WatchError::WatchSnapshotTooLarge {
                actual_bytes: frame.len(),
                max_bytes: WATCH_SNAPSHOT_MAX_BYTES,
            });
        }
        let min_len = WATCH_BIN_HEADER_LEN.saturating_add(WATCH_BIN_CHECKSUM_LEN);
        if frame.len() < min_len {
            return Err(WatchError::FrameIntegrity(String::from("frame too short")));
        }
        let body_end = frame.len().saturating_sub(WATCH_BIN_CHECKSUM_LEN);
        let (signed_part, checksum) = frame.split_at(body_end);
        let expected_hash = blake3::hash(signed_part);
        let expected_tag = expected_hash
            .as_bytes()
            .get(..WATCH_BIN_CHECKSUM_LEN)
            .ok_or_else(|| WatchError::FrameIntegrity(String::from("checksum slice failure")))?;
        if !bool::from(checksum.ct_eq(expected_tag)) {
            return Err(WatchError::FrameIntegrity(String::from(
                "BLAKE3 frame checksum mismatch",
            )));
        }
        let magic = signed_part.get(..4).unwrap_or(&[]);
        if magic != WATCH_BIN_MAGIC {
            return Err(WatchError::FrameIntegrity(String::from("invalid magic")));
        }
        let ver_bytes: [u8; 2] = signed_part
            .get(4..6)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| WatchError::FrameIntegrity(String::from("missing version")))?;
        let version = u16::from_le_bytes(ver_bytes);
        if version != WATCH_SNAPSHOT_SCHEMA_VERSION {
            return Err(WatchError::FrameIntegrity(format!(
                "unsupported WatchSnapshot schema version {version}"
            )));
        }
        let len_bytes: [u8; 4] = signed_part
            .get(6..10)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| WatchError::FrameIntegrity(String::from("missing payload length")))?;
        let declared_len = usize::try_from(u32::from_le_bytes(len_bytes))
            .map_err(|_| WatchError::FrameIntegrity(String::from("length overflow")))?;
        let payload = signed_part.get(WATCH_BIN_HEADER_LEN..).unwrap_or(&[]);
        if payload.len() != declared_len {
            return Err(WatchError::FrameIntegrity(String::from(
                "declared payload length mismatch",
            )));
        }
        serde_json::from_slice(payload)
            .map_err(|e| WatchError::Codec(format!("json decode failed: {e}")))
    }

    /// Computes dynamic watchOS Smart Stack relevance score (`SPEC-17 §3.3`):
    /// Nominal = `10`, Active Saga = `70`, Active Signing Handoff = `85`,
    /// Sentinel Caution/High = `90`, Sentinel Critical = `100`.
    #[must_use]
    pub const fn smart_stack_relevance(&self) -> u8 {
        if self.sentinel_severity >= 3 {
            100
        } else if self.sentinel_severity >= 1 {
            90
        } else if self.active_signing_digest_tail.is_some() {
            85
        } else if !self.active_sagas.is_empty() {
            70
        } else {
            10
        }
    }
}

/// Projects a bounded [`WatchSnapshotV1`] directly from the authoritative [`ViewModelSnapshot`].
///
/// Automatically respects `PrivacyMode::Redacted` (replacing balances with `••••` and omitting
/// numeric avoided-loss bps on alerts) and caps alerts (`<= 4`) & sagas (`<= 3`).
#[must_use]
pub fn project_watch_snapshot(
    snapshot: &ViewModelSnapshot,
    pause_capability_nonce: Option<u64>,
) -> WatchSnapshotV1 {
    let privacy_redacted = snapshot.shell.privacy == PrivacyMode::Redacted;
    let generated = snapshot.shell.now_unix_ms;
    let stale_after = generated.saturating_add(15 * 60 * 1_000);

    let alert_cap = snapshot.sentinel.alerts.len().min(WATCH_MAX_ALERTS);
    let mut active_alerts = Vec::with_capacity(alert_cap);
    for a in snapshot.sentinel.alerts.iter().take(WATCH_MAX_ALERTS) {
        active_alerts.push(WatchAlertSummary {
            event_id: truncate_chars(&a.event_id, 48),
            chain_label: truncate_chars(&a.chain_label, 16),
            trigger_kind: truncate_chars(&a.trigger_kind, 48),
            severity: a.severity.as_u8(),
            avoided_loss_bps: if privacy_redacted {
                None
            } else {
                Some(a.avoided_loss_bps)
            },
            acknowledged: a.acknowledged,
        });
    }

    let mut active_sagas = Vec::new();
    for s in snapshot
        .saga
        .sagas
        .iter()
        .filter(|s| s.state.is_active())
        .take(WATCH_MAX_SAGAS)
    {
        if active_sagas.capacity() == 0 {
            active_sagas.reserve_exact(snapshot.saga.sagas.len().min(WATCH_MAX_SAGAS));
        }
        active_sagas.push(WatchSagaSummary {
            saga_id_short: truncate_chars(&s.saga_id_short, 12),
            route_label: format_route_label(
                &s.src_chain_label,
                &s.dst_chain_label,
                &s.asset_symbol,
            ),
            phase_index: s.state.phase_index(),
            phase_label: String::from(s.state.label()),
            eta_secs: s.eta_p50_secs,
            confirmations_text: format_confirmations_text(
                s.current_confirmations,
                s.target_confirmations,
            ),
        });
    }

    let active_signing_digest_tail = snapshot
        .signing_handoff
        .active_intent
        .as_ref()
        .filter(|i| i.status.is_pending())
        .map(|i| truncate_chars(&i.approval_digest_short, 6));

    WatchSnapshotV1 {
        schema_version: WATCH_SNAPSHOT_SCHEMA_VERSION,
        generated_at_unix_ms: generated,
        stale_after_unix_ms: stale_after,
        privacy_redacted,
        base_currency: String::from(snapshot.shell.base_currency.ticker()),
        net_realizable_display: truncate_chars(&snapshot.fleet.total_ice_realizable.display, 48),
        delta_24h_display: truncate_chars(&snapshot.fleet.delta_24h_display, 48),
        exit_gap_bps: snapshot.fleet.aggregate_exit_gap_bps,
        min_health_factor_bps: snapshot.fleet.min_health_factor_bps,
        sentinel_severity: snapshot.sentinel.overall_severity.as_u8(),
        sentinel_summary: truncate_chars(&snapshot.sentinel.summary, WATCH_MAX_SUMMARY_CHARS),
        active_alerts,
        active_sagas,
        active_signing_digest_tail,
        pause_capability_nonce,
    }
}

#[inline]
fn truncate_str(input: &str, max_chars: usize) -> &str {
    if input.len() <= max_chars {
        return input;
    }
    if let Some(prefix) = input.as_bytes().get(..max_chars)
        && prefix.is_ascii()
    {
        return input.get(..max_chars).unwrap_or(input);
    }
    match input.char_indices().nth(max_chars) {
        Some((byte_idx, _)) => input.get(..byte_idx).unwrap_or(input),
        None => input,
    }
}

#[inline]
fn truncate_chars(input: &str, max_chars: usize) -> String {
    String::from(truncate_str(input, max_chars))
}

fn format_route_label(src: &str, dst: &str, asset: &str) -> String {
    const MAX_CHARS: usize = 40;
    let mut out = String::with_capacity(
        src.len()
            .saturating_add(dst.len())
            .saturating_add(asset.len())
            .saturating_add(7)
            .min(MAX_CHARS.saturating_mul(4)),
    );
    let mut remaining = MAX_CHARS;
    for part in [src, "\u{2192}", dst, " \u{00b7} ", asset] {
        if remaining == 0 {
            break;
        }
        let chunk = truncate_str(part, remaining);
        out.push_str(chunk);
        let taken = if chunk.is_ascii() {
            chunk.len()
        } else {
            chunk.chars().count()
        };
        remaining = remaining.saturating_sub(taken);
    }
    out
}

fn format_confirmations_text(current: u32, target: u32) -> String {
    let cur_u64 = u64::from(current);
    let tgt_u64 = u64::from(target);
    let mut bytes = Vec::with_capacity(
        dec_len_u64(cur_u64)
            .saturating_add(1)
            .saturating_add(dec_len_u64(tgt_u64)),
    );
    write_u64_dec(&mut bytes, cur_u64);
    bytes.push(b'/');
    write_u64_dec(&mut bytes, tgt_u64);
    String::from_utf8(bytes).unwrap_or_default()
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "unit tests combine ? propagation with assert_eq! diagnostics"
)]
mod watch_encode_parity_tests {
    use super::{
        WATCH_BIN_CHECKSUM_LEN, WATCH_BIN_HEADER_LEN, WATCH_BIN_MAGIC, WATCH_MAX_ALERTS,
        WATCH_MAX_SAGAS, WATCH_MAX_SUMMARY_CHARS, WATCH_SNAPSHOT_MAX_BYTES, WatchAlertSummary,
        WatchError, WatchSagaSummary, WatchSnapshotV1, exact_json_len, format_confirmations_text,
        format_route_label, max_json_bytes_upper_bound, min_json_bytes_lower_bound, truncate_chars,
        truncate_str,
    };

    /// Reference implementation of `encode_json_pruned` (pre-optimization baseline).
    fn ref_encode_json_pruned(snapshot: &WatchSnapshotV1) -> Result<Vec<u8>, WatchError> {
        if let Ok(bytes) = snapshot.encode_json_strict() {
            return Ok(bytes);
        }
        let mut pruned = WatchSnapshotV1 {
            schema_version: snapshot.schema_version,
            generated_at_unix_ms: snapshot.generated_at_unix_ms,
            stale_after_unix_ms: snapshot.stale_after_unix_ms,
            privacy_redacted: snapshot.privacy_redacted,
            base_currency: truncate_chars(&snapshot.base_currency, 16),
            net_realizable_display: truncate_chars(&snapshot.net_realizable_display, 48),
            delta_24h_display: truncate_chars(&snapshot.delta_24h_display, 48),
            exit_gap_bps: snapshot.exit_gap_bps,
            min_health_factor_bps: snapshot.min_health_factor_bps,
            sentinel_severity: snapshot.sentinel_severity,
            sentinel_summary: truncate_chars(&snapshot.sentinel_summary, WATCH_MAX_SUMMARY_CHARS),
            active_alerts: snapshot
                .active_alerts
                .iter()
                .take(WATCH_MAX_ALERTS)
                .map(|a| WatchAlertSummary {
                    event_id: truncate_chars(&a.event_id, 48),
                    chain_label: truncate_chars(&a.chain_label, 16),
                    trigger_kind: truncate_chars(&a.trigger_kind, 48),
                    severity: a.severity,
                    avoided_loss_bps: a.avoided_loss_bps,
                    acknowledged: a.acknowledged,
                })
                .collect(),
            active_sagas: snapshot
                .active_sagas
                .iter()
                .take(WATCH_MAX_SAGAS)
                .map(|s| WatchSagaSummary {
                    saga_id_short: truncate_chars(&s.saga_id_short, 12),
                    route_label: truncate_chars(&s.route_label, 40),
                    phase_index: s.phase_index,
                    phase_label: truncate_chars(&s.phase_label, 32),
                    eta_secs: s.eta_secs,
                    confirmations_text: truncate_chars(&s.confirmations_text, 16),
                })
                .collect(),
            active_signing_digest_tail: snapshot
                .active_signing_digest_tail
                .as_deref()
                .map(|t| truncate_chars(t, 12)),
            pause_capability_nonce: snapshot.pause_capability_nonce,
        };
        while let Err(WatchError::WatchSnapshotTooLarge { .. }) = pruned.encode_json_strict() {
            if !pruned.active_sagas.is_empty() {
                let _ = pruned.active_sagas.pop();
            } else if !pruned.active_alerts.is_empty() {
                let _ = pruned.active_alerts.pop();
            } else {
                break;
            }
        }
        pruned.encode_json_strict()
    }

    /// Reference implementation of `encode_binary` (pre-optimization baseline).
    fn ref_encode_binary(snapshot: &WatchSnapshotV1) -> Result<Vec<u8>, WatchError> {
        let payload = serde_json::to_vec(snapshot)
            .map_err(|e| WatchError::Codec(format!("json encode failed: {e}")))?;
        let total_len = WATCH_BIN_HEADER_LEN
            .saturating_add(payload.len())
            .saturating_add(WATCH_BIN_CHECKSUM_LEN);
        if total_len > WATCH_SNAPSHOT_MAX_BYTES {
            return Err(WatchError::WatchSnapshotTooLarge {
                actual_bytes: total_len,
                max_bytes: WATCH_SNAPSHOT_MAX_BYTES,
            });
        }
        let payload_len_u32 = u32::try_from(payload.len())
            .map_err(|_| WatchError::Codec(String::from("payload length exceeds u32")))?;
        let mut frame = Vec::with_capacity(total_len);
        frame.extend_from_slice(&WATCH_BIN_MAGIC);
        frame.extend_from_slice(&snapshot.schema_version.to_le_bytes());
        frame.extend_from_slice(&payload_len_u32.to_le_bytes());
        frame.extend_from_slice(&payload);
        let digest = blake3::hash(&frame);
        let tag = digest
            .as_bytes()
            .get(..WATCH_BIN_CHECKSUM_LEN)
            .ok_or_else(|| WatchError::FrameIntegrity(String::from("failed deriving checksum")))?;
        frame.extend_from_slice(tag);
        Ok(frame)
    }

    fn minimal_snapshot() -> WatchSnapshotV1 {
        WatchSnapshotV1 {
            schema_version: 0,
            generated_at_unix_ms: 0,
            stale_after_unix_ms: 0,
            privacy_redacted: true,
            base_currency: String::new(),
            net_realizable_display: String::new(),
            delta_24h_display: String::new(),
            exit_gap_bps: 0,
            min_health_factor_bps: Some(0),
            sentinel_severity: 0,
            sentinel_summary: String::new(),
            active_alerts: Vec::new(),
            active_sagas: Vec::new(),
            active_signing_digest_tail: Some(String::new()),
            pause_capability_nonce: Some(0),
        }
    }

    fn minimal_alert() -> WatchAlertSummary {
        WatchAlertSummary {
            event_id: String::new(),
            chain_label: String::new(),
            trigger_kind: String::new(),
            severity: 0,
            avoided_loss_bps: Some(0),
            acknowledged: true,
        }
    }

    fn minimal_saga() -> WatchSagaSummary {
        WatchSagaSummary {
            saga_id_short: String::new(),
            route_label: String::new(),
            phase_index: 0,
            phase_label: String::new(),
            eta_secs: 0,
            confirmations_text: String::new(),
        }
    }

    #[test]
    fn watch_size_bounds_are_mathematically_sound() -> Result<(), String> {
        // 1. Minimal root snapshot (absolute minimum serialized JSON size).
        let min_root = minimal_snapshot();
        let min_root_len = serde_json::to_vec(&min_root)
            .map_err(|e| e.to_string())?
            .len();
        assert_eq!(min_root_len, 346);
        assert!(min_json_bytes_lower_bound(&min_root) <= min_root_len);
        assert!(min_root_len <= max_json_bytes_upper_bound(&min_root));

        // 2. Minimal alert & saga entries (verifies 104 B alert / 107 B saga lower bounds never
        //    overestimate even with `Some(0)` and `true`).
        let mut with_alerts = minimal_snapshot();
        for _ in 0..10 {
            with_alerts.active_alerts.push(minimal_alert());
        }
        let alerts_len = serde_json::to_vec(&with_alerts)
            .map_err(|e| e.to_string())?
            .len();
        assert!(
            min_json_bytes_lower_bound(&with_alerts) <= alerts_len,
            "lower bound {} > actual {}",
            min_json_bytes_lower_bound(&with_alerts),
            alerts_len
        );

        let mut with_sagas = minimal_snapshot();
        for _ in 0..10 {
            with_sagas.active_sagas.push(minimal_saga());
        }
        let sagas_len = serde_json::to_vec(&with_sagas)
            .map_err(|e| e.to_string())?
            .len();
        assert!(
            min_json_bytes_lower_bound(&with_sagas) <= sagas_len,
            "lower bound {} > actual {}",
            min_json_bytes_lower_bound(&with_sagas),
            sagas_len
        );

        // 3. Worst-case JSON escaping (`\u0000`, `"`, `\`) + MAX integers -> upper bound holds.
        let esc = "\u{0000}\u{0001}\"\\\u{001f}".repeat(8);
        let worst = WatchSnapshotV1 {
            schema_version: u16::MAX,
            generated_at_unix_ms: u64::MAX,
            stale_after_unix_ms: u64::MAX,
            privacy_redacted: false,
            base_currency: esc.clone(),
            net_realizable_display: esc.clone(),
            delta_24h_display: esc.clone(),
            exit_gap_bps: u32::MAX,
            min_health_factor_bps: Some(u32::MAX),
            sentinel_severity: u8::MAX,
            sentinel_summary: esc.clone(),
            active_alerts: vec![WatchAlertSummary {
                event_id: esc.clone(),
                chain_label: esc.clone(),
                trigger_kind: esc.clone(),
                severity: u8::MAX,
                avoided_loss_bps: Some(u32::MAX),
                acknowledged: false,
            }],
            active_sagas: vec![WatchSagaSummary {
                saga_id_short: esc.clone(),
                route_label: esc.clone(),
                phase_index: u8::MAX,
                phase_label: esc.clone(),
                eta_secs: u64::MAX,
                confirmations_text: esc.clone(),
            }],
            active_signing_digest_tail: Some(esc),
            pause_capability_nonce: Some(u64::MAX),
        };
        let worst_len = serde_json::to_vec(&worst).map_err(|e| e.to_string())?.len();
        assert!(
            worst_len <= max_json_bytes_upper_bound(&worst),
            "actual {} > upper bound {}",
            worst_len,
            max_json_bytes_upper_bound(&worst)
        );
        assert!(min_json_bytes_lower_bound(&worst) <= worst_len);
        Ok(())
    }

    fn sample_tiny_snapshot() -> WatchSnapshotV1 {
        WatchSnapshotV1 {
            schema_version: 1,
            generated_at_unix_ms: 1_795_876_200_000,
            stale_after_unix_ms: 1_795_877_100_000,
            privacy_redacted: false,
            base_currency: String::from("USDC"),
            net_realizable_display: String::from("125,430.12 USDC"),
            delta_24h_display: String::from("+1,240.50 USDC"),
            exit_gap_bps: 41,
            min_health_factor_bps: Some(21_400),
            sentinel_severity: 1,
            sentinel_summary: String::from("Nominal"),
            active_alerts: vec![minimal_alert()],
            active_sagas: vec![minimal_saga()],
            active_signing_digest_tail: Some(String::from("ab12cd")),
            pause_capability_nonce: Some(7),
        }
    }

    #[test]
    fn watch_encode_exact_json_and_binary_boundaries() -> Result<(), String> {
        let tiny = sample_tiny_snapshot();
        assert_eq!(
            tiny.encode_json_pruned().map_err(|e| e.to_string())?,
            ref_encode_json_pruned(&tiny).map_err(|e| e.to_string())?
        );
        let tiny_bin = tiny.encode_binary().map_err(|e| e.to_string())?;
        assert_eq!(
            tiny_bin,
            ref_encode_binary(&tiny).map_err(|e| e.to_string())?
        );
        assert_eq!(
            WatchSnapshotV1::decode_binary(&tiny_bin).map_err(|e| e.to_string())?,
            tiny
        );

        // Exact JSON boundary: 16,383 / 16,384 / 16,385 bytes.
        let mut base = minimal_snapshot();
        base.schema_version = 1;
        let base_len = serde_json::to_vec(&base).map_err(|e| e.to_string())?.len();
        for target_len in [
            WATCH_SNAPSHOT_MAX_BYTES - 1,
            WATCH_SNAPSHOT_MAX_BYTES,
            WATCH_SNAPSHOT_MAX_BYTES + 1,
        ] {
            let mut snap = base.clone();
            snap.sentinel_summary = "x".repeat(target_len.saturating_sub(base_len));
            let raw_len = serde_json::to_vec(&snap).map_err(|e| e.to_string())?.len();
            assert_eq!(raw_len, target_len);

            let got = snap.encode_json_pruned().map_err(|e| e.to_string())?;
            let expected = ref_encode_json_pruned(&snap).map_err(|e| e.to_string())?;
            assert_eq!(got, expected, "pruned parity at {target_len} bytes");
            if target_len <= WATCH_SNAPSHOT_MAX_BYTES {
                assert_eq!(got.len(), target_len);
            } else {
                assert!(got.len() <= WATCH_SNAPSHOT_MAX_BYTES);
            }
        }

        // Exact binary boundary: total frame = 16,384 (Ok) vs 16,385 (WatchSnapshotTooLarge).
        let max_bin_payload =
            WATCH_SNAPSHOT_MAX_BYTES - WATCH_BIN_HEADER_LEN - WATCH_BIN_CHECKSUM_LEN;
        let mut bin_ok = base.clone();
        bin_ok.sentinel_summary = "y".repeat(max_bin_payload.saturating_sub(base_len));
        let got_bin_ok = bin_ok.encode_binary().map_err(|e| e.to_string())?;
        assert_eq!(got_bin_ok.len(), WATCH_SNAPSHOT_MAX_BYTES);
        assert_eq!(
            got_bin_ok,
            ref_encode_binary(&bin_ok).map_err(|e| e.to_string())?
        );
        assert_eq!(
            WatchSnapshotV1::decode_binary(&got_bin_ok).map_err(|e| e.to_string())?,
            bin_ok
        );

        let mut bin_over = base;
        bin_over.sentinel_summary = "y".repeat(max_bin_payload.saturating_sub(base_len) + 1);
        assert_eq!(
            bin_over.encode_binary(),
            Err(WatchError::WatchSnapshotTooLarge {
                actual_bytes: WATCH_SNAPSHOT_MAX_BYTES + 1,
                max_bytes: WATCH_SNAPSHOT_MAX_BYTES,
            })
        );
        Ok(())
    }

    #[test]
    fn watch_encode_json_pruned_massive_and_borderline_parity() -> Result<(), String> {
        let tiny = sample_tiny_snapshot();
        for (n_alerts, n_sagas, pad) in [(25usize, 10usize, 300usize), (500, 100, 120)] {
            let mut big = tiny.clone();
            big.sentinel_summary = "s".repeat(pad);
            big.active_alerts = (0..n_alerts)
                .map(|i| WatchAlertSummary {
                    event_id: format!("evt_{i:04}_{}", "a".repeat(pad)),
                    chain_label: String::from("Base"),
                    trigger_kind: format!("Pool Reserve Drain {}", "b".repeat(pad)),
                    severity: 2,
                    avoided_loss_bps: Some(250),
                    acknowledged: false,
                })
                .collect();
            big.active_sagas = (0..n_sagas)
                .map(|i| WatchSagaSummary {
                    saga_id_short: format!("{i:06x}"),
                    route_label: format!("ETH->Base USDC {}", "c".repeat(pad)),
                    phase_index: 2,
                    phase_label: String::from("Bridge Transit"),
                    eta_secs: 90,
                    confirmations_text: String::from("4/6"),
                })
                .collect();
            let got = big.encode_json_pruned().map_err(|e| e.to_string())?;
            let expected = ref_encode_json_pruned(&big).map_err(|e| e.to_string())?;
            assert_eq!(got, expected, "parity for {n_alerts}a/{n_sagas}s");
            assert!(got.len() <= WATCH_SNAPSHOT_MAX_BYTES);
        }
        Ok(())
    }

    #[test]
    fn direct_json_encoder_matches_serde_json_across_all_bytes_utf8_and_options()
    -> Result<(), String> {
        let mut all_ascii = String::with_capacity(128);
        for b in 0u8..=127u8 {
            all_ascii.push(char::from(b));
        }
        let utf8_mix =
            String::from("ETH\u{2192}Base \u{00b7} caf\u{00e9} /\u{2028}\u{2029}\u{1f680}");
        let snapshots = [
            minimal_snapshot(),
            sample_tiny_snapshot(),
            WatchSnapshotV1 {
                schema_version: u16::MAX,
                generated_at_unix_ms: u64::MAX,
                stale_after_unix_ms: 999_999_999_999_999_999,
                privacy_redacted: true,
                base_currency: all_ascii.clone(),
                net_realizable_display: utf8_mix.clone(),
                delta_24h_display: String::from("\"\n\r\t\\"),
                exit_gap_bps: u32::MAX,
                min_health_factor_bps: None,
                sentinel_severity: u8::MAX,
                sentinel_summary: format!("{all_ascii}{utf8_mix}"),
                active_alerts: vec![
                    WatchAlertSummary {
                        event_id: all_ascii.clone(),
                        chain_label: utf8_mix.clone(),
                        trigger_kind: String::from("a\"b\\c/d"),
                        severity: 3,
                        avoided_loss_bps: None,
                        acknowledged: false,
                    },
                    WatchAlertSummary {
                        event_id: String::from("e2"),
                        chain_label: String::from("OP"),
                        trigger_kind: String::from("k2"),
                        severity: 0,
                        avoided_loss_bps: Some(u32::MAX),
                        acknowledged: true,
                    },
                ],
                active_sagas: vec![
                    WatchSagaSummary {
                        saga_id_short: all_ascii,
                        route_label: utf8_mix,
                        phase_index: 4,
                        phase_label: String::from("Finalize"),
                        eta_secs: u64::MAX,
                        confirmations_text: format_confirmations_text(u32::MAX, 0),
                    },
                    minimal_saga(),
                ],
                active_signing_digest_tail: None,
                pause_capability_nonce: None,
            },
        ];

        for (idx, snap) in snapshots.iter().enumerate() {
            let expected = serde_json::to_vec(snap).map_err(|e| e.to_string())?;
            assert_eq!(exact_json_len(snap), expected.len(), "exact_len #{idx}");
            let strict = snap.encode_json_strict().map_err(|e| e.to_string())?;
            assert_eq!(strict, expected, "strict json parity #{idx}");
            let pruned = snap.encode_json_pruned().map_err(|e| e.to_string())?;
            assert_eq!(pruned, expected, "pruned json parity #{idx}");
            let bin = snap.encode_binary().map_err(|e| e.to_string())?;
            assert_eq!(
                bin,
                ref_encode_binary(snap).map_err(|e| e.to_string())?,
                "binary parity #{idx}"
            );
            if snap.schema_version == super::WATCH_SNAPSHOT_SCHEMA_VERSION {
                assert_eq!(
                    WatchSnapshotV1::decode_binary(&bin).map_err(|e| e.to_string())?,
                    *snap,
                    "decode roundtrip #{idx}"
                );
            } else {
                assert!(
                    matches!(
                        WatchSnapshotV1::decode_binary(&bin),
                        Err(WatchError::FrameIntegrity(_))
                    ),
                    "unsupported schema version must fail decode #{idx}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn borderline_control_char_expansion_and_truncate_utf8_parity() -> Result<(), String> {
        // Control chars expand 1 byte -> 6 bytes in JSON, so lower_bound <= 16,384 while exact
        // JSON length exceeds 16,384 bytes (borderline overflow path).
        let mut borderline = minimal_snapshot();
        borderline.schema_version = 1;
        borderline.sentinel_summary = String::from(char::from(0u8)).repeat(2_800);
        assert!(min_json_bytes_lower_bound(&borderline) <= WATCH_SNAPSHOT_MAX_BYTES);
        let serde_bytes = serde_json::to_vec(&borderline).map_err(|e| e.to_string())?;
        assert!(serde_bytes.len() > WATCH_SNAPSHOT_MAX_BYTES);
        assert_eq!(exact_json_len(&borderline), serde_bytes.len());
        assert_eq!(
            borderline.encode_json_strict(),
            Err(WatchError::WatchSnapshotTooLarge {
                actual_bytes: serde_bytes.len(),
                max_bytes: WATCH_SNAPSHOT_MAX_BYTES,
            })
        );
        assert_eq!(
            borderline.encode_binary(),
            Err(WatchError::WatchSnapshotTooLarge {
                actual_bytes: WATCH_BIN_HEADER_LEN + serde_bytes.len() + WATCH_BIN_CHECKSUM_LEN,
                max_bytes: WATCH_SNAPSHOT_MAX_BYTES,
            })
        );
        assert_eq!(
            borderline.encode_json_pruned().map_err(|e| e.to_string())?,
            ref_encode_json_pruned(&borderline).map_err(|e| e.to_string())?
        );

        // Exhaustive UTF-8 truncation & route-label parity across char boundaries.
        let samples = [
            "",
            "ascii-only-text-0123456789",
            "caf\u{00e9}-ETH\u{2192}Base \u{00b7} \u{1f680}\u{1f680}\u{1f680}",
            "\u{1f680}\u{1f680}\u{1f680}\u{1f680}\u{1f680}",
        ];
        for s in samples {
            for max_chars in [0usize, 1, 2, 3, 4, 5, 10, 40, 100] {
                let ref_trunc: String = s.chars().take(max_chars).collect();
                assert_eq!(truncate_str(s, max_chars), ref_trunc.as_str());
                assert_eq!(truncate_chars(s, max_chars), ref_trunc);
            }
        }
        for (src, dst, asset) in [
            ("ETH", "Base", "USDC"),
            (
                "Arbitrum One Long Chain Name",
                "Optimism Superchain",
                "Wrapped Ether",
            ),
            (
                "ETH\u{1f680}\u{1f680}\u{1f680}\u{1f680}\u{1f680}",
                "Base\u{00e9}\u{00e9}\u{00e9}\u{00e9}",
                "cbBTC\u{1f680}\u{1f680}\u{1f680}",
            ),
        ] {
            let expected: String = format!("{src}\u{2192}{dst} \u{00b7} {asset}")
                .chars()
                .take(40)
                .collect();
            assert_eq!(format_route_label(src, dst, asset), expected);
        }
        for (c, t) in [(0u32, 0u32), (4, 6), (9, 10), (u32::MAX, u32::MAX)] {
            assert_eq!(format_confirmations_text(c, t), format!("{c}/{t}"));
        }

        // Verify 8-byte SWAR escape predicate has zero false positives or false negatives across
        // every byte value (0x00..=0xFF) in every lane (0..8) with boundary neighbor bytes.
        for fill in [0x20u8, 0x21, 0x23, 0x5b, 0x5d, 0x7f, 0x80, 0xff] {
            assert!(!super::word_needs_json_escape(u64::from_ne_bytes(
                [fill; 8]
            )));
            for lane in 0..8usize {
                for b in 0u8..=255u8 {
                    let mut arr = [fill; 8];
                    if let Some(slot) = arr.get_mut(lane) {
                        *slot = b;
                    }
                    let expected = b < 0x20 || b == b'"' || b == b'\\';
                    assert_eq!(
                        super::word_needs_json_escape(u64::from_ne_bytes(arr)),
                        expected,
                        "SWAR mismatch fill={fill:#x} lane={lane} b={b:#x}"
                    );
                }
            }
        }
        Ok(())
    }
}
