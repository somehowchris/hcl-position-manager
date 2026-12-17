//! `HPM-LINK/1` cross-ecosystem continuity protocol (`NAT-009`, `SPEC-17 §4.2`).
//!
//! Bridges Linux/Windows GPUI Desktop <-> iOS/Android Mobile with zero centralized cloud dependency:
//! - One-time QR pairing session state machine (`Idle -> AwaitingPeerScan -> AwaitingSasConfirm -> Paired -> Revoked`)
//! - Deterministic 6-character visual Short Authentication String (SAS): `BLAKE3(handshake)[0..3]` hex
//! - Authenticated Encrypt-then-MAC envelope using workspace-pinned zero-new-dependency primitives
//!   (`BLAKE3` keyed XOF stream cipher + `HMAC-SHA256` 32-byte tag with constant-time verification
//!   via `subtle::ConstantTimeEq`). Any 1-byte tamper in header, nonce, sequence, AAD, ciphertext,
//!   or tag fails closed with **`DiagCode::E8100`**!
//! - Independent `approval_digest` verification on the receiving device before displaying the
//!   signing handoff sheet.

use hmac::{Hmac, Mac as _};
use hpm_domain::DiagCode;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq as _;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Canonical `HPM-LINK/1` protocol identifier embedded in pairing QR codes.
pub const HPM_LINK_PROTOCOL: &str = "hpm-link/1";

/// Canonical local LAN mDNS service type (`ADR-001` zero-cloud primary transport).
pub const HPM_LINK_MDNS_SERVICE: &str = "_hpm-link._tcp.local";

/// Binary envelope magic prefix.
const ENVELOPE_MAGIC: [u8; 8] = *b"HPMLINK1";
/// Envelope wire format version.
const ENVELOPE_VERSION: u8 = 1;
/// Header byte size: `magic(8) + version(1) + nonce(24) + seq(8) + aad_len(4) + ct_len(4)`.
const ENVELOPE_HEADER_LEN: usize = 8 + 1 + 24 + 8 + 4 + 4;
/// HMAC-SHA256 authentication tag size in bytes.
const ENVELOPE_TAG_LEN: usize = 32;
/// Defensive upper cap on decoded envelope payload size (`256 KiB`).
pub const MAX_LINK_ENVELOPE_BYTES: usize = 256 * 1024;

type HmacSha256 = Hmac<Sha256>;

/// Zeroizing 32-byte shared transport session key (strictly transport auth — NEVER an EVM key!).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct LinkSharedKey([u8; 32]);

impl core::fmt::Debug for LinkSharedKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("LinkSharedKey([REDACTED])")
    }
}

impl LinkSharedKey {
    /// Constructs a shared key from 32 caller-supplied bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Derives a symmetric 32-byte key from a slice, rejecting lengths other than 32 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`LinkError::InvalidKeyLength`] (`E8100`) if `bytes.len() != 32`.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, LinkError> {
        let arr: [u8; 32] = bytes.try_into().map_err(|_| LinkError::InvalidKeyLength {
            actual_bytes: bytes.len(),
        })?;
        Ok(Self(arr))
    }

    /// Derives the domain-separated 32-byte BLAKE3 encryption subkey (auto-zeroized on drop).
    fn enc_key(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(blake3::derive_key("hpm-link/1:b3xof-enc-key", &self.0))
    }

    /// Derives the domain-separated 32-byte HMAC-SHA256 authentication subkey (auto-zeroized on drop).
    fn mac_key(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(blake3::derive_key(
            "hpm-link/1:hmac-sha256-mac-key",
            &self.0,
        ))
    }
}

/// Lifecycle states of an `HPM-LINK/1` device pairing session (`NAT-009`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 5-state HPM-LINK/1 pairing session machine"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingSessionState {
    /// No active pairing session.
    #[default]
    Idle,
    /// Initiator (desktop) displayed QR code and awaits companion scan.
    AwaitingPeerScan,
    /// Both devices exchanged ephemeral public keys and await visual 6-char SAS confirmation.
    AwaitingSasConfirm,
    /// Mutually authenticated paired session ready for E2EE envelope exchange.
    Paired,
    /// Session explicitly revoked or failed SAS verification.
    Revoked,
}

/// QR code payload emitted by Desktop to initiate `HPM-LINK/1` pairing (`SPEC-17 §4.2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingQrPayload {
    /// Protocol identifier (`"hpm-link/1"`).
    pub proto: String,
    /// Opaque initiator device ID (zero PII).
    pub device_id: String,
    /// Human-readable device label (e.g., `"Workstation (Linux)"`).
    pub device_label: String,
    /// Platform tag (`"linux"`, `"windows"`, `"macos"`).
    pub platform: String,
    /// Hex-encoded 32-byte ephemeral transport public key.
    pub ephemeral_pk_hex: String,
    /// Hex-encoded 16-byte SAS handshake salt.
    pub sas_salt_hex: String,
    /// Local mDNS service discovery record (`"_hpm-link._tcp.local"`).
    pub lan_mdns_service: String,
    /// Optional operator self-hosted WebSocket relay URL (zero third-party cloud relay).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_hosted_relay_url: Option<String>,
}

/// Stateful `HPM-LINK/1` pairing session controller with monotonic replay protection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingSession {
    /// Unique session ID.
    pub session_id: String,
    /// Current pairing state.
    pub state: PairingSessionState,
    /// Local initiator device ID.
    pub local_device_id: String,
    /// Initiator ephemeral 32-byte public key.
    pub initiator_pk: [u8; 32],
    /// 16-byte handshake SAS salt.
    pub sas_salt: [u8; 16],
    /// Peer device ID once scanned.
    pub peer_device_id: Option<String>,
    /// Peer label once scanned.
    pub peer_label: Option<String>,
    /// Peer platform once scanned.
    pub peer_platform: Option<String>,
    /// Peer ephemeral 32-byte public key once exchanged.
    pub responder_pk: Option<[u8; 32]>,
    /// Derived 6-char lowercase hex visual SAS once both keys are present.
    pub derived_sas: Option<String>,
    /// Next outbound sequence number (strictly monotonic).
    pub next_tx_seq: u64,
    /// Highest verified inbound sequence number (`None` before first message).
    pub last_rx_seq: Option<u64>,
    /// Creation timestamp (Unix ms).
    pub created_at_unix_ms: u64,
    /// Session expiration timestamp (Unix ms) for unpaired QR handshake.
    pub expires_at_unix_ms: u64,
}

/// Cleartext payload transported inside an authenticated `HPM-LINK/1` signing-handoff envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningHandoffPayload {
    /// Canonical `ExecutionId` (`0x...`).
    pub execution_id: String,
    /// Canonical full `0x...` `approval_digest` verified independently by the receiver!
    pub approval_digest: String,
    /// Target EVM chain ID.
    pub chain_id: u64,
    /// Leased EOA or Safe nonce.
    pub nonce: u64,
    /// Unsigned EIP-1559 or Safe EIP-712 JSON payload (strictly zero private keys!).
    pub unsigned_payload_json: String,
    /// Certificate expiration timestamp (Unix ms).
    pub expires_at_unix_ms: u64,
    /// Opaque sender device ID.
    pub sender_device_id: String,
}

/// Verified result returned by [`open_envelope`] and [`verify_envelope_and_digest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedHandoffEnvelope {
    /// Authenticated 24-byte nonce from the envelope header.
    pub nonce_hex: String,
    /// Authenticated monotonic sequence number.
    pub seq: u64,
    /// Authenticated BLAKE3 digest of `payload.unsigned_payload_json`.
    pub payload_blake3_hex: String,
    /// Decrypted and verified [`SigningHandoffPayload`].
    pub payload: SigningHandoffPayload,
}

/// Fail-closed error type for `HPM-LINK/1` operations (tamper & mismatch map strictly to `E8100`!).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed HPM-LINK/1 error taxonomy mapping tamper failures to DiagCode::E8100"
)]
#[derive(Debug, Error, PartialEq, Eq)]
pub enum LinkError {
    /// Shared key length was not 32 bytes.
    #[error("[E8100] invalid HPM-LINK/1 key length: expected 32 bytes, got {actual_bytes}")]
    InvalidKeyLength {
        /// Supplied key byte length.
        actual_bytes: usize,
    },
    /// Envelope header, length, version, or payload encoding was malformed.
    #[error("[E8100] malformed HPM-LINK/1 envelope: {0}")]
    MalformedEnvelope(String),
    /// Envelope MAC authentication failed (1-byte tamper in header, nonce, AAD, ciphertext, or tag!).
    #[error("[E8100] HPM-LINK/1 envelope integrity verification failed (possible tamper)")]
    IntegrityCheckFailed,
    /// Independent `approval_digest` verification failed on the receiving device.
    #[error("[E8100] HPM-LINK/1 approval_digest mismatch: expected `{expected}`, got `{actual}`")]
    DigestMismatch {
        /// Expected digest (or 6-hex tail).
        expected: String,
        /// Payload digest observed after decryption.
        actual: String,
    },
    /// Replay or out-of-order sequence number rejected fail-closed.
    #[error("[E8100] HPM-LINK/1 replay/out-of-order sequence rejected (seq={seq})")]
    ReplaySequenceRejected {
        /// Rejected sequence number.
        seq: u64,
    },
    /// Visual 6-character SAS confirmation failed; session revoked fail-closed.
    #[error("[E8100] HPM-LINK/1 visual SAS mismatch — session revoked")]
    SasMismatch,
    /// Illegal pairing session state transition.
    #[error("[E8100] invalid HPM-LINK/1 pairing state transition from {from:?} to {to:?}")]
    InvalidStateTransition {
        /// Current pairing state.
        from: PairingSessionState,
        /// Rejected target state.
        to: PairingSessionState,
    },
    /// Pairing handshake or envelope exceeded expiration timestamp.
    #[error("[E8101] HPM-LINK/1 handshake or handoff expired")]
    Expired,
}

impl LinkError {
    /// Returns the canonical stable [`DiagCode`] (`DiagCode::E8100` on tamper/mismatch/malformed;
    /// `DiagCode::E8101` on expiration).
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::InvalidKeyLength { .. }
            | Self::MalformedEnvelope(_)
            | Self::IntegrityCheckFailed
            | Self::DigestMismatch { .. }
            | Self::ReplaySequenceRejected { .. }
            | Self::SasMismatch
            | Self::InvalidStateTransition { .. } => DiagCode::E8100,
            Self::Expired => DiagCode::E8101,
        }
    }

    /// Returns the short canonical diagnostic code string (`"E8100"` or `"E8101"`).
    #[must_use]
    pub const fn code_str(&self) -> &'static str {
        match self.diag_code() {
            DiagCode::E8101 => "E8101",
            _ => "E8100",
        }
    }
}

/// Derives the deterministic 6-character lowercase hex visual Short Authentication String (SAS).
///
/// Computed as `BLAKE3("hpm-link/1:sas:" || initiator_pk || responder_pk || sas_salt)[0..3]`
/// (`SPEC-17 §4.2`).
#[must_use]
pub fn derive_visual_sas(
    initiator_pk: &[u8; 32],
    responder_pk: &[u8; 32],
    sas_salt: &[u8; 16],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"hpm-link/1:sas:");
    hasher.update(initiator_pk);
    hasher.update(responder_pk);
    hasher.update(sas_salt);
    let digest = hasher.finalize();
    let bytes = digest.as_bytes();
    let b0 = bytes.first().copied().unwrap_or(0);
    let b1 = bytes.get(1).copied().unwrap_or(0);
    let b2 = bytes.get(2).copied().unwrap_or(0);
    hex::encode([b0, b1, b2])
}

/// Parameters for initiating a new `HPM-LINK/1` pairing session on the desktop workstation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingStartParams {
    /// Unique pairing session identifier.
    pub session_id: String,
    /// Opaque local initiator device ID (zero PII / zero EVM keys).
    pub local_device_id: String,
    /// Human-readable device label (e.g., `"Workstation (Linux)"`).
    pub local_label: String,
    /// Platform slug (`"linux"`, `"windows"`, `"macos"`).
    pub local_platform: String,
    /// Ephemeral 32-byte initiator transport public key.
    pub initiator_pk: [u8; 32],
    /// Random 16-byte handshake SAS salt.
    pub sas_salt: [u8; 16],
    /// Optional operator self-hosted relay URL (`None` for local LAN mDNS only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_hosted_relay_url: Option<String>,
    /// Current deterministic clock (Unix ms).
    pub now_unix_ms: u64,
    /// Unpaired QR handshake TTL in milliseconds.
    pub ttl_ms: u64,
}

impl PairingSession {
    /// Initiates a new desktop pairing session in [`PairingSessionState::AwaitingPeerScan`] and
    /// returns the QR payload to display.
    #[must_use]
    pub fn start_initiator(params: PairingStartParams) -> (Self, PairingQrPayload) {
        let qr = PairingQrPayload {
            proto: String::from(HPM_LINK_PROTOCOL),
            device_id: String::from(params.local_device_id.as_str()),
            device_label: params.local_label,
            platform: params.local_platform,
            ephemeral_pk_hex: hex::encode(params.initiator_pk),
            sas_salt_hex: hex::encode(params.sas_salt),
            lan_mdns_service: String::from(HPM_LINK_MDNS_SERVICE),
            self_hosted_relay_url: params.self_hosted_relay_url,
        };
        let session = Self {
            session_id: params.session_id,
            state: PairingSessionState::AwaitingPeerScan,
            local_device_id: params.local_device_id,
            initiator_pk: params.initiator_pk,
            sas_salt: params.sas_salt,
            peer_device_id: None,
            peer_label: None,
            peer_platform: None,
            responder_pk: None,
            derived_sas: None,
            next_tx_seq: 1,
            last_rx_seq: None,
            created_at_unix_ms: params.now_unix_ms,
            expires_at_unix_ms: params.now_unix_ms.saturating_add(params.ttl_ms),
        };
        (session, qr)
    }

    /// Registers the companion's ephemeral public key (`AwaitingPeerScan -> AwaitingSasConfirm`)
    /// and computes the deterministic 6-character visual SAS.
    ///
    /// # Errors
    ///
    /// Returns [`LinkError::InvalidStateTransition`] or [`LinkError::Expired`].
    pub fn accept_peer_handshake(
        &mut self,
        peer_device_id: &str,
        peer_label: &str,
        peer_platform: &str,
        responder_pk: [u8; 32],
        now_unix_ms: u64,
    ) -> Result<String, LinkError> {
        if self.state != PairingSessionState::AwaitingPeerScan {
            return Err(LinkError::InvalidStateTransition {
                from: self.state,
                to: PairingSessionState::AwaitingSasConfirm,
            });
        }
        if now_unix_ms >= self.expires_at_unix_ms {
            self.state = PairingSessionState::Revoked;
            return Err(LinkError::Expired);
        }
        let sas = derive_visual_sas(&self.initiator_pk, &responder_pk, &self.sas_salt);
        self.peer_device_id = Some(String::from(peer_device_id));
        self.peer_label = Some(String::from(peer_label));
        self.peer_platform = Some(String::from(peer_platform));
        self.responder_pk = Some(responder_pk);
        self.derived_sas = Some(String::from(sas.as_str()));
        self.state = PairingSessionState::AwaitingSasConfirm;
        Ok(sas)
    }

    /// Completes pairing (`AwaitingSasConfirm -> Paired`) when the operator confirms the visual
    /// 6-char SAS matches both devices; any mismatch revokes the session fail-closed (`E8100`).
    ///
    /// # Errors
    ///
    /// Returns [`LinkError::SasMismatch`], [`LinkError::Expired`], or [`LinkError::InvalidStateTransition`].
    pub fn confirm_sas(&mut self, confirmed_sas: &str, now_unix_ms: u64) -> Result<(), LinkError> {
        if self.state != PairingSessionState::AwaitingSasConfirm {
            return Err(LinkError::InvalidStateTransition {
                from: self.state,
                to: PairingSessionState::Paired,
            });
        }
        if now_unix_ms >= self.expires_at_unix_ms {
            self.state = PairingSessionState::Revoked;
            return Err(LinkError::Expired);
        }
        let expected = self.derived_sas.as_deref().unwrap_or("");
        let provided = confirmed_sas.trim().to_ascii_lowercase();
        if expected.len() != 6
            || provided.len() != 6
            || !bool::from(expected.as_bytes().ct_eq(provided.as_bytes()))
        {
            self.state = PairingSessionState::Revoked;
            return Err(LinkError::SasMismatch);
        }
        self.state = PairingSessionState::Paired;
        Ok(())
    }

    /// Explicitly revokes this pairing session.
    pub const fn revoke(&mut self) {
        self.state = PairingSessionState::Revoked;
    }

    /// Allocates the next strictly monotonic outbound sequence number.
    ///
    /// # Errors
    ///
    /// Returns [`LinkError::InvalidStateTransition`] if not [`PairingSessionState::Paired`].
    pub const fn allocate_tx_seq(&mut self) -> Result<u64, LinkError> {
        if !matches!(self.state, PairingSessionState::Paired) {
            return Err(LinkError::InvalidStateTransition {
                from: self.state,
                to: PairingSessionState::Paired,
            });
        }
        let seq = self.next_tx_seq;
        self.next_tx_seq = self.next_tx_seq.saturating_add(1);
        Ok(seq)
    }

    /// Validates and records a strictly increasing inbound sequence number (anti-replay guard).
    ///
    /// # Errors
    ///
    /// Returns [`LinkError::ReplaySequenceRejected`] (`E8100`) on duplicate/stale sequence numbers.
    pub fn record_rx_seq(&mut self, seq: u64) -> Result<(), LinkError> {
        if self.state != PairingSessionState::Paired {
            return Err(LinkError::InvalidStateTransition {
                from: self.state,
                to: PairingSessionState::Paired,
            });
        }
        if seq == 0 || self.last_rx_seq.is_some_and(|prev| seq <= prev) {
            return Err(LinkError::ReplaySequenceRejected { seq });
        }
        self.last_rx_seq = Some(seq);
        Ok(())
    }
}

/// Seals a [`SigningHandoffPayload`] into an authenticated `HPM-LINK/1` binary envelope using
/// Encrypt-then-MAC (`BLAKE3` keyed XOF stream + `HMAC-SHA256` 32-byte tag).
///
/// # Errors
///
/// Returns [`LinkError::MalformedEnvelope`] if JSON encoding fails or exceeds [`MAX_LINK_ENVELOPE_BYTES`].
pub fn seal_envelope(
    shared_key: &LinkSharedKey,
    nonce: [u8; 24],
    seq: u64,
    aad: &[u8],
    payload: &SigningHandoffPayload,
) -> Result<Vec<u8>, LinkError> {
    let plaintext = serde_json::to_vec(payload)
        .map_err(|e| LinkError::MalformedEnvelope(format!("payload encode failed: {e}")))?;
    let total_len = ENVELOPE_HEADER_LEN
        .saturating_add(aad.len())
        .saturating_add(plaintext.len())
        .saturating_add(ENVELOPE_TAG_LEN);
    if total_len > MAX_LINK_ENVELOPE_BYTES {
        return Err(LinkError::MalformedEnvelope(format!(
            "envelope size {total_len} exceeds {MAX_LINK_ENVELOPE_BYTES}-byte limit"
        )));
    }

    let aad_len_u32 = u32::try_from(aad.len())
        .map_err(|_| LinkError::MalformedEnvelope(String::from("aad length overflow")))?;
    let ct_len_u32 = u32::try_from(plaintext.len())
        .map_err(|_| LinkError::MalformedEnvelope(String::from("ciphertext length overflow")))?;

    let mut ciphertext = plaintext;
    let enc_key = shared_key.enc_key();
    apply_keystream(&enc_key, &nonce, seq, &mut ciphertext);

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&ENVELOPE_MAGIC);
    out.push(ENVELOPE_VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&aad_len_u32.to_le_bytes());
    out.extend_from_slice(&ct_len_u32.to_le_bytes());
    out.extend_from_slice(aad);
    out.extend_from_slice(&ciphertext);

    let mac_key = shared_key.mac_key();
    let tag = compute_envelope_mac(&mac_key, &out)?;
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Verifies the `HMAC-SHA256` tag in constant time (before decrypting!) and decrypts an
/// `HPM-LINK/1` binary envelope. Any 1-byte tamper fails closed with
/// [`LinkError::IntegrityCheckFailed`] (`DiagCode::E8100`).
///
/// # Errors
///
/// Returns [`LinkError::IntegrityCheckFailed`] or [`LinkError::MalformedEnvelope`] (`E8100`).
pub fn open_envelope(
    shared_key: &LinkSharedKey,
    envelope_bytes: &[u8],
    expected_aad: &[u8],
) -> Result<VerifiedHandoffEnvelope, LinkError> {
    if envelope_bytes.len() > MAX_LINK_ENVELOPE_BYTES {
        return Err(LinkError::MalformedEnvelope(String::from(
            "envelope exceeds maximum size",
        )));
    }
    let min_len = ENVELOPE_HEADER_LEN.saturating_add(ENVELOPE_TAG_LEN);
    if envelope_bytes.len() < min_len {
        return Err(LinkError::MalformedEnvelope(String::from(
            "envelope shorter than header + MAC tag",
        )));
    }

    let split_idx = envelope_bytes.len().saturating_sub(ENVELOPE_TAG_LEN);
    let (authenticated_body, provided_tag) = envelope_bytes.split_at(split_idx);

    // Always verify MAC in constant time BEFORE parsing or decrypting any ciphertext bytes!
    let mac_key = shared_key.mac_key();
    let expected_tag = compute_envelope_mac(&mac_key, authenticated_body)?;
    if !bool::from(provided_tag.ct_eq(&expected_tag)) {
        return Err(LinkError::IntegrityCheckFailed);
    }

    let magic = authenticated_body.get(..8).unwrap_or(&[]);
    if magic != ENVELOPE_MAGIC {
        return Err(LinkError::MalformedEnvelope(String::from(
            "invalid envelope magic",
        )));
    }
    let version = authenticated_body.get(8).copied().unwrap_or(0);
    if version != ENVELOPE_VERSION {
        return Err(LinkError::MalformedEnvelope(format!(
            "unsupported envelope version {version}"
        )));
    }

    let nonce: [u8; 24] = authenticated_body
        .get(9..33)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| LinkError::MalformedEnvelope(String::from("missing nonce")))?;
    let seq_bytes: [u8; 8] = authenticated_body
        .get(33..41)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| LinkError::MalformedEnvelope(String::from("missing seq")))?;
    let seq = u64::from_le_bytes(seq_bytes);

    let aad_len_bytes: [u8; 4] = authenticated_body
        .get(41..45)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| LinkError::MalformedEnvelope(String::from("missing aad_len")))?;
    let ct_len_bytes: [u8; 4] = authenticated_body
        .get(45..49)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| LinkError::MalformedEnvelope(String::from("missing ct_len")))?;

    let aad_len = usize::try_from(u32::from_le_bytes(aad_len_bytes))
        .map_err(|_| LinkError::MalformedEnvelope(String::from("aad_len overflow")))?;
    let ct_len = usize::try_from(u32::from_le_bytes(ct_len_bytes))
        .map_err(|_| LinkError::MalformedEnvelope(String::from("ct_len overflow")))?;

    let aad_end = ENVELOPE_HEADER_LEN
        .checked_add(aad_len)
        .ok_or_else(|| LinkError::MalformedEnvelope(String::from("aad bounds overflow")))?;
    let ct_end = aad_end
        .checked_add(ct_len)
        .ok_or_else(|| LinkError::MalformedEnvelope(String::from("ct bounds overflow")))?;
    if ct_end != authenticated_body.len() {
        return Err(LinkError::MalformedEnvelope(String::from(
            "header lengths do not match envelope size",
        )));
    }

    let aad = authenticated_body
        .get(ENVELOPE_HEADER_LEN..aad_end)
        .unwrap_or(&[]);
    if !bool::from(aad.ct_eq(expected_aad)) {
        return Err(LinkError::IntegrityCheckFailed);
    }

    let ct_slice = authenticated_body.get(aad_end..ct_end).unwrap_or(&[]);
    let mut plaintext = Vec::with_capacity(ct_slice.len());
    plaintext.extend_from_slice(ct_slice);
    let enc_key = shared_key.enc_key();
    apply_keystream(&enc_key, &nonce, seq, &mut plaintext);

    let payload_res = serde_json::from_slice::<SigningHandoffPayload>(&plaintext)
        .map_err(|e| LinkError::MalformedEnvelope(format!("payload decode failed: {e}")));
    plaintext.zeroize();
    let payload = payload_res?;
    let payload_blake3_hex =
        hex::encode(blake3::hash(payload.unsigned_payload_json.as_bytes()).as_bytes());

    Ok(VerifiedHandoffEnvelope {
        nonce_hex: hex::encode(nonce),
        seq,
        payload_blake3_hex,
        payload,
    })
}

/// Opens an authenticated `HPM-LINK/1` envelope and independently verifies `approval_digest`.
///
/// Accepts either a full 64-hex `0x...` digest or a canonical 6-hex tail in constant time, failing
/// closed with `DiagCode::E8100` on tamper or digest mismatch.
///
/// # Errors
///
/// Returns [`LinkError`] with `diag_code() == DiagCode::E8100` on any integrity or digest failure.
pub fn verify_envelope_and_digest(
    shared_key: &LinkSharedKey,
    envelope_bytes: &[u8],
    expected_aad: &[u8],
    expected_digest_hex: &str,
) -> Result<VerifiedHandoffEnvelope, LinkError> {
    let verified = open_envelope(shared_key, envelope_bytes, expected_aad)?;
    verify_approval_digest_match(&verified.payload.approval_digest, expected_digest_hex)?;
    Ok(verified)
}

/// Independently compares `actual_digest_hex` against `expected_digest_hex` in constant time.
///
/// Accepts strictly either a full 64-hex (32-byte) digest OR an exact 6-hex (3-byte) anti-phishing
/// tail — any other expected length is rejected fail-closed with [`LinkError::DigestMismatch`] (`E8100`).
///
/// # Errors
///
/// Returns [`LinkError::DigestMismatch`] (`E8100`) on mismatch or non-canonical length/hex.
pub fn verify_approval_digest_match(
    actual_digest_hex: &str,
    expected_digest_hex: &str,
) -> Result<(), LinkError> {
    let actual_norm = strip_0x_lower(actual_digest_hex);
    let expected_norm = strip_0x_lower(expected_digest_hex);

    let actual_bytes = hex::decode(&actual_norm).map_err(|_| LinkError::DigestMismatch {
        expected: String::from(expected_digest_hex),
        actual: String::from(actual_digest_hex),
    })?;
    let expected_bytes = hex::decode(&expected_norm).map_err(|_| LinkError::DigestMismatch {
        expected: String::from(expected_digest_hex),
        actual: String::from(actual_digest_hex),
    })?;

    let matched = match expected_bytes.len() {
        32 if actual_bytes.len() == 32 => {
            bool::from(actual_bytes.as_slice().ct_eq(expected_bytes.as_slice()))
        }
        3 if actual_bytes.len() >= 3 => {
            let start = actual_bytes.len().saturating_sub(3);
            actual_bytes
                .get(start..)
                .is_some_and(|tail| bool::from(tail.ct_eq(expected_bytes.as_slice())))
        }
        _ => false,
    };

    if matched {
        Ok(())
    } else {
        Err(LinkError::DigestMismatch {
            expected: String::from(expected_digest_hex),
            actual: String::from(actual_digest_hex),
        })
    }
}

fn strip_0x_lower(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    stripped.to_ascii_lowercase()
}

fn apply_keystream(enc_key: &[u8; 32], nonce: &[u8; 24], seq: u64, buf: &mut [u8]) {
    let mut hasher = blake3::Hasher::new_keyed(enc_key);
    hasher.update(b"hpm-link/1:stream:");
    hasher.update(nonce);
    hasher.update(&seq.to_le_bytes());
    let mut reader = hasher.finalize_xof();
    let mut chunk_mask = [0u8; 64];
    for chunk in buf.chunks_mut(chunk_mask.len()) {
        let len = chunk.len();
        if let Some(mask_slice) = chunk_mask.get_mut(..len) {
            reader.fill(mask_slice);
            for (b, m) in chunk.iter_mut().zip(mask_slice.iter()) {
                *b ^= *m;
            }
        }
    }
    chunk_mask.zeroize();
}

fn compute_envelope_mac(mac_key: &[u8; 32], body: &[u8]) -> Result<[u8; 32], LinkError> {
    let mut mac = HmacSha256::new_from_slice(mac_key)
        .map_err(|_| LinkError::InvalidKeyLength { actual_bytes: 0 })?;
    mac.update(b"hpm-link/1:mac:");
    mac.update(body);
    Ok(mac.finalize().into_bytes().into())
}
