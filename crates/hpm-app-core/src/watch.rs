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

/// Count the compact JSON stream, including escapes, without storing the rejected payload.
struct ByteCounter {
    bytes: usize,
}

impl std::io::Write for ByteCounter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.bytes = self
            .bytes
            .checked_add(data.len())
            .ok_or(std::io::ErrorKind::InvalidData)?;
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct BoundedVecWriter<'a> {
    buf: &'a mut Vec<u8>,
    limit: usize,
    overflowed: bool,
}

impl std::io::Write for BoundedVecWriter<'_> {
    #[inline]
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            self.overflowed = true;
            return Err(std::io::Error::other("watch snapshot size limit exceeded"));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    #[inline]
    fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            self.overflowed = true;
            return Err(std::io::Error::other("watch snapshot size limit exceeded"));
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }

    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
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
/// This also serves as the initial capacity hint. It includes the quotes for an empty
/// signing digest tail, but leaves the tail's contents to the strict and binary cap checks.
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
///
/// Every UTF-8 byte in a JSON string expands to at most 6 bytes (`\u00XX`), so when this upper
/// bound is `<= limit` we can serialize directly into `Vec<u8>` without per-token bounds checks.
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

fn try_encode_json_bounded(
    snapshot: &WatchSnapshotV1,
    buf: &mut Vec<u8>,
    limit: usize,
) -> Result<bool, WatchError> {
    if buf
        .len()
        .saturating_add(max_json_bytes_upper_bound(snapshot))
        <= limit
    {
        serde_json::to_writer(&mut *buf, snapshot)
            .map_err(|e| WatchError::Codec(format!("json encode failed: {e}")))?;
        return Ok(buf.len() <= limit);
    }
    let mut writer = BoundedVecWriter {
        buf,
        limit,
        overflowed: false,
    };
    match serde_json::to_writer(&mut writer, snapshot) {
        Ok(()) => Ok(true),
        Err(_) if writer.overflowed => Ok(false),
        Err(e) => Err(WatchError::Codec(format!("json encode failed: {e}"))),
    }
}

impl WatchSnapshotV1 {
    /// Count the tail's UTF-8 bytes without changing buffer reservations or pruning.
    /// Escaping can only increase this lower bound.
    fn exceeds_limit_with_digest(&self, min_bytes: usize) -> bool {
        let tail_len = self
            .active_signing_digest_tail
            .as_deref()
            .map_or(0, str::len);
        min_bytes.saturating_add(tail_len) > WATCH_SNAPSHOT_MAX_BYTES
    }

    /// Only called after the lower bound or the bounded writer has established overflow.
    fn overflow_error(&self, framing_bytes: usize) -> WatchError {
        let mut count = ByteCounter {
            bytes: framing_bytes,
        };
        match serde_json::to_writer(&mut count, self) {
            Ok(()) => WatchError::WatchSnapshotTooLarge {
                actual_bytes: count.bytes,
                max_bytes: WATCH_SNAPSHOT_MAX_BYTES,
            },
            Err(e) => WatchError::Codec(format!("json encode failed: {e}")),
        }
    }

    /// Encodes this snapshot as compact JSON, failing closed with
    /// [`WatchError::WatchSnapshotTooLarge`] if the output exceeds `16,384` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::WatchSnapshotTooLarge`] or [`WatchError::Codec`].
    pub fn encode_json_strict(&self) -> Result<Vec<u8>, WatchError> {
        if self.exceeds_limit_with_digest(min_json_bytes_lower_bound(self)) {
            return Err(self.overflow_error(0));
        }
        let mut bytes = Vec::with_capacity(512);
        if !try_encode_json_bounded(self, &mut bytes, WATCH_SNAPSHOT_MAX_BYTES)? {
            return Err(self.overflow_error(0));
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
        let mut buf = if min_json_bytes_lower_bound(self) <= WATCH_SNAPSHOT_MAX_BYTES {
            let mut fast_buf = Vec::with_capacity(
                min_json_bytes_lower_bound(self).clamp(512, WATCH_SNAPSHOT_MAX_BYTES),
            );
            if try_encode_json_bounded(self, &mut fast_buf, WATCH_SNAPSHOT_MAX_BYTES)? {
                return Ok(fast_buf);
            }
            fast_buf
        } else {
            Vec::new()
        };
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

        if buf.capacity() == 0 {
            buf.reserve(min_json_bytes_lower_bound(&pruned).clamp(512, WATCH_SNAPSHOT_MAX_BYTES));
        }

        loop {
            buf.clear();
            if try_encode_json_bounded(&pruned, &mut buf, WATCH_SNAPSHOT_MAX_BYTES)? {
                return Ok(buf);
            }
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
        let framing_bytes = WATCH_BIN_HEADER_LEN + WATCH_BIN_CHECKSUM_LEN;
        let min_frame_len = min_json_bytes_lower_bound(self).saturating_add(framing_bytes);
        if self.exceeds_limit_with_digest(min_frame_len) {
            return Err(self.overflow_error(framing_bytes));
        }
        let body_limit = WATCH_SNAPSHOT_MAX_BYTES.saturating_sub(WATCH_BIN_CHECKSUM_LEN);
        let mut frame = Vec::with_capacity(min_frame_len.max(512));
        frame.extend_from_slice(&WATCH_BIN_MAGIC);
        frame.extend_from_slice(&self.schema_version.to_le_bytes());
        frame.extend_from_slice(&[0u8; 4]);
        if !try_encode_json_bounded(self, &mut frame, body_limit)? {
            return Err(self.overflow_error(framing_bytes));
        }
        let payload_len = frame.len().saturating_sub(WATCH_BIN_HEADER_LEN);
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

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "unit tests combine ? propagation with assert_eq! diagnostics"
)]
mod watch_encode_parity_tests {
    use super::{
        WATCH_BIN_CHECKSUM_LEN, WATCH_BIN_HEADER_LEN, WATCH_BIN_MAGIC, WATCH_MAX_ALERTS,
        WATCH_MAX_SAGAS, WATCH_MAX_SUMMARY_CHARS, WATCH_SNAPSHOT_MAX_BYTES, WatchAlertSummary,
        WatchError, WatchSagaSummary, WatchSnapshotV1, max_json_bytes_upper_bound,
        min_json_bytes_lower_bound, truncate_chars,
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
            let raw = serde_json::to_vec(&snap).map_err(|e| e.to_string())?;
            assert_eq!(raw.len(), target_len);
            let strict = if target_len <= WATCH_SNAPSHOT_MAX_BYTES {
                Ok(raw)
            } else {
                Err(WatchError::WatchSnapshotTooLarge {
                    actual_bytes: target_len,
                    max_bytes: WATCH_SNAPSHOT_MAX_BYTES,
                })
            };
            assert_eq!(snap.encode_json_strict(), strict);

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
    fn watch_digest_tail_at_json_and_binary_limits() -> Result<(), String> {
        let mut snap = minimal_snapshot();
        snap.schema_version = 1;
        let min_bytes = min_json_bytes_lower_bound(&snap);
        let framing = WATCH_BIN_HEADER_LEN + WATCH_BIN_CHECKSUM_LEN;
        let max_payload = WATCH_SNAPSHOT_MAX_BYTES - framing;
        for len in [
            max_payload,
            max_payload + 1,
            WATCH_SNAPSHOT_MAX_BYTES,
            WATCH_SNAPSHOT_MAX_BYTES + 1,
        ] {
            // The minimal snapshot's lower bound is exact for unescaped UTF-8.
            let prefix = "📈";
            let padding = "x".repeat(len - min_bytes - prefix.len());
            snap.active_signing_digest_tail = Some(format!("{prefix}{padding}"));
            let raw = serde_json::to_vec(&snap).map_err(|e| e.to_string())?;
            assert_eq!(raw.len(), len);
            assert_eq!(
                snap.exceeds_limit_with_digest(min_bytes),
                len > WATCH_SNAPSHOT_MAX_BYTES
            );
            assert_eq!(
                snap.exceeds_limit_with_digest(min_bytes + framing),
                len > max_payload
            );
            assert_eq!(snap.encode_binary(), ref_encode_binary(&snap));
            assert_eq!(snap.encode_json_pruned(), ref_encode_json_pruned(&snap));
            if len <= WATCH_SNAPSHOT_MAX_BYTES {
                assert_eq!(snap.encode_json_strict(), Ok(raw));
            } else {
                assert_eq!(
                    snap.encode_json_strict(),
                    Err(WatchError::WatchSnapshotTooLarge {
                        actual_bytes: len,
                        max_bytes: WATCH_SNAPSHOT_MAX_BYTES,
                    })
                );
            }
        }
        Ok(())
    }

    #[test]
    fn watch_unrepresentable_byte_count_is_a_codec_error() {
        assert!(matches!(
            minimal_snapshot().overflow_error(usize::MAX),
            WatchError::Codec(_)
        ));
    }

    #[test]
    fn watch_overflow_counts_escaped_utf8_and_framing() -> Result<(), String> {
        let mut snap = sample_tiny_snapshot();
        snap.active_signing_digest_tail = Some(String::from("📈\n\"\\"));
        // The small input crosses the cap only after escaping. The large one cannot fit
        // even before escaping. Both must count the fields following the summary too.
        for summary in ["\0".repeat(3_000), "x".repeat(1 << 20)] {
            snap.sentinel_summary = summary;
            let json_len = serde_json::to_vec(&snap).map_err(|e| e.to_string())?.len();
            assert_eq!(
                snap.encode_json_strict(),
                Err(WatchError::WatchSnapshotTooLarge {
                    actual_bytes: json_len,
                    max_bytes: WATCH_SNAPSHOT_MAX_BYTES,
                })
            );
            assert_eq!(
                snap.encode_binary(),
                Err(WatchError::WatchSnapshotTooLarge {
                    actual_bytes: WATCH_BIN_HEADER_LEN + json_len + WATCH_BIN_CHECKSUM_LEN,
                    max_bytes: WATCH_SNAPSHOT_MAX_BYTES,
                })
            );
        }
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
}
