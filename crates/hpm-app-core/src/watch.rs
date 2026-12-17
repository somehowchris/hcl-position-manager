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

impl WatchSnapshotV1 {
    /// Encodes this snapshot as compact JSON, failing closed with
    /// [`WatchError::WatchSnapshotTooLarge`] if the output exceeds `16,384` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::WatchSnapshotTooLarge`] or [`WatchError::Codec`].
    pub fn encode_json_strict(&self) -> Result<Vec<u8>, WatchError> {
        let bytes = serde_json::to_vec(self)
            .map_err(|e| WatchError::Codec(format!("json encode failed: {e}")))?;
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
        if let Ok(bytes) = self.encode_json_strict() {
            return Ok(bytes);
        }
        let mut pruned = Self {
            schema_version: self.schema_version,
            generated_at_unix_ms: self.generated_at_unix_ms,
            stale_after_unix_ms: self.stale_after_unix_ms,
            privacy_redacted: self.privacy_redacted,
            base_currency: truncate_chars(&self.base_currency, 16),
            net_realizable_display: truncate_chars(&self.net_realizable_display, 48),
            delta_24h_display: truncate_chars(&self.delta_24h_display, 48),
            exit_gap_bps: self.exit_gap_bps,
            min_health_factor_bps: self.min_health_factor_bps,
            sentinel_severity: self.sentinel_severity,
            sentinel_summary: truncate_chars(&self.sentinel_summary, WATCH_MAX_SUMMARY_CHARS),
            active_alerts: self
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
            active_sagas: self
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
            active_signing_digest_tail: self
                .active_signing_digest_tail
                .as_deref()
                .map(|t| truncate_chars(t, 12)),
            pause_capability_nonce: self.pause_capability_nonce,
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

    /// Encodes this snapshot into the compact tagged binary frame (`HPMW` + version + length +
    /// JSON body + 4-byte BLAKE3 checksum) enforcing total frame size `<= 16,384` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::WatchSnapshotTooLarge`] or [`WatchError::Codec`].
    pub fn encode_binary(&self) -> Result<Vec<u8>, WatchError> {
        let payload = serde_json::to_vec(self)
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
        frame.extend_from_slice(&self.schema_version.to_le_bytes());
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

    let active_alerts = snapshot
        .sentinel
        .alerts
        .iter()
        .take(WATCH_MAX_ALERTS)
        .map(|a| WatchAlertSummary {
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
        })
        .collect();

    let active_sagas = snapshot
        .saga
        .sagas
        .iter()
        .filter(|s| s.state.is_active())
        .take(WATCH_MAX_SAGAS)
        .map(|s| WatchSagaSummary {
            saga_id_short: truncate_chars(&s.saga_id_short, 12),
            route_label: truncate_chars(
                &format!(
                    "{}\u{2192}{} \u{00b7} {}",
                    s.src_chain_label, s.dst_chain_label, s.asset_symbol
                ),
                40,
            ),
            phase_index: s.state.phase_index(),
            phase_label: String::from(s.state.label()),
            eta_secs: s.eta_p50_secs,
            confirmations_text: format!("{}/{}", s.current_confirmations, s.target_confirmations),
        })
        .collect();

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

fn truncate_chars(input: &str, max_chars: usize) -> String {
    input.chars().take(max_chars).collect()
}
