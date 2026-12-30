//! Zero-custody `rkyv 0.8.18` guardian IPC wire schemas and RFC-2104 HMAC-SHA256 authentication
//! (`SPEC-14 §3.6 & §5.3`, `ADR-030 §3`, `INV-CLI-06`).
//!
//! `hpm-exex-core` and `hpm-exex-sentinel` NEVER hold EVM private keys, keystores, or signing
//! crates. Authorized protection exits cross the OS process boundary to the isolated `hpm-exec`
//! guardian daemon over `/run/hpm/sentinel-exec.sock` (`0600` + `SO_PEERCRED`) as short-lived
//! (`expires_at <= now + 12s`), monotonically sequenced (`intent_seq`), HMAC-SHA256-authenticated
//! [`ProtectionTriggerIntent`] and [`ProtectionIntentCancel`] frames (`E9130`).

#![expect(
    clippy::exhaustive_enums,
    reason = "closed zero-custody guardian wire ontologies and rkyv Archive-generated mirror enums"
)]

use hmac::{Hmac, Mac};
use hpm_domain::Chain;
use hpm_kernel::ConfirmationTier;
use hpm_pool_state::{AddressBytes, B256Bytes};
use rkyv::rancor::Error as RkyvError;
use rkyv::ser::Serializer;
use rkyv::ser::writer::Buffer;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::error::ExExCoreError;
use crate::feed::OverlayPin;

type HmacSha256 = Hmac<Sha256>;

/// `HPMX` lane for outbound [`ProtectionTriggerIntent`] requests (`sentinel -> guardian`).
pub const GUARDIAN_LANE_TRIGGER_INTENT: u8 = 0;

/// `HPMX` lane for outbound [`ProtectionIntentCancel`] reorg cancellations (`sentinel -> guardian`).
pub const GUARDIAN_LANE_INTENT_CANCEL: u8 = 1;

/// `HPMX` lane for [`ProtectionIntentAck`] replies (`guardian -> sentinel`).
pub const GUARDIAN_LANE_INTENT_ACK: u8 = 2;

/// Hard upper bound on guardian intent lifetime (`expires_at_unix_secs <= now + 12s`,
/// `SPEC-14 §3.6`, `ADR-030 §3`).
pub const MAX_GUARDIAN_INTENT_TTL_SECS: u64 = 12;

/// Minimum required session HMAC-SHA256 shared secret length in bytes (256 bits).
pub const MIN_GUARDIAN_HMAC_KEY_LEN: usize = 32;

/// Maximum `HPMX` payload length permitted on `/run/hpm/sentinel-exec.sock` (`64 KiB`).
pub const MAX_GUARDIAN_FRAME_BYTES: u32 = 64 * 1024;

/// Maximum valid unwind percentage in basis points (`100.00%`).
pub const MAX_UNWIND_PCT_BPS: u16 = 10_000;

/// Canonical domain separator for [`ProtectionTriggerIntent`] RFC-2104 HMAC-SHA256 tags.
pub const GUARDIAN_HMAC_DOMAIN_TRIGGER_V1: &[u8] = b"hpm.guardian.trigger_intent.v1";

/// Canonical domain separator for [`ProtectionIntentCancel`] RFC-2104 HMAC-SHA256 tags.
pub const GUARDIAN_HMAC_DOMAIN_CANCEL_V1: &[u8] = b"hpm.guardian.intent_cancel.v1";

/// `rkyv`-archivable confirmation confidence tier mirrored 1:1 with
/// [`hpm_kernel::ConfirmationTier`] (`SPEC-14 §3.5 & §5.3`).
#[repr(u8)]
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub enum GuardianConfirmationTier {
    /// Unconfirmed Ethereum L1 mempool tx (default `M_tier = 30_000` = `3.00x`).
    Tier0UnconfirmedMempool = 0,
    /// Append-only OP 200 ms Flashblock or Arbitrum 125 ms Fast Feed (`M_tier = 15_000` = `1.50x`).
    Tier1SequencerPreconf = 1,
    /// Canonical sealed block — ETH L1 or Base post-Denim 200 ms (`M_tier = 11_500` = `1.15x`).
    Tier2CanonicalBlock = 2,
}

impl GuardianConfirmationTier {
    /// Returns the canonical wire discriminant byte (`0..=2`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Tier0UnconfirmedMempool => 0,
            Self::Tier1SequencerPreconf => 1,
            Self::Tier2CanonicalBlock => 2,
        }
    }
}

impl From<ConfirmationTier> for GuardianConfirmationTier {
    fn from(value: ConfirmationTier) -> Self {
        match value {
            ConfirmationTier::Tier0UnconfirmedMempool => Self::Tier0UnconfirmedMempool,
            ConfirmationTier::Tier1SequencerPreconf => Self::Tier1SequencerPreconf,
            ConfirmationTier::Tier2CanonicalBlock => Self::Tier2CanonicalBlock,
        }
    }
}

impl From<GuardianConfirmationTier> for ConfirmationTier {
    fn from(value: GuardianConfirmationTier) -> Self {
        match value {
            GuardianConfirmationTier::Tier0UnconfirmedMempool => Self::Tier0UnconfirmedMempool,
            GuardianConfirmationTier::Tier1SequencerPreconf => Self::Tier1SequencerPreconf,
            GuardianConfirmationTier::Tier2CanonicalBlock => Self::Tier2CanonicalBlock,
        }
    }
}

/// Inclusion-rail atomic bundle conditioning mode (`SPEC-14 §3.5 & §5.3`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum BundleConditioningMode {
    /// Ethereum L1 atomic backrun `[T_threat, T_exit]` (`canRevert: false`, `T_threat` omitted
    /// from `revertingTxHashes` / `droppingTxHashes`).
    L1AtomicBackrun = 0,
    /// Ethereum L1 atomic frontrun `[T_exit, T_threat]` conditioned on `T_threat` still succeeding.
    L1AtomicFrontrunIfPreserving = 1,
    /// Ethereum L1 private standalone exit gated by the 5-point anti-bait credibility proof.
    L1PrivateStandaloneCredible = 2,
    /// L2 sequencer Priority Gas Auction (`eth_sendRawTransaction` on Base 200 ms, OP 200 ms
    /// Flashblock `k+1`, or Arbitrum 125 ms PGA / FCFS fallback).
    L2SequencerPga = 3,
}

impl BundleConditioningMode {
    /// Returns the canonical wire discriminant byte (`0..=3`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::L1AtomicBackrun => 0,
            Self::L1AtomicFrontrunIfPreserving => 1,
            Self::L1PrivateStandaloneCredible => 2,
            Self::L2SequencerPga => 3,
        }
    }
}

/// Zero-custody / delegated guardian execution tier declared by `policy "protect"` (`SPEC-14 §3.1
/// & §3.6`, `ADR-030 §3`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum GuardianCustodyTier {
    /// Default zero-custody unsigned webhook / `SealedExecutable` export.
    Tier0UnsignedWebhook = 0,
    /// Makina Caliber pre-committed emergency unwind/repay Merkle leaf (`ADR-029` DS-2b).
    Tier1MakinaLeaf = 1,
    /// Safe Path A: rolling owner-pre-signed EIP-712 `SafeTx` guarded by `HpmPostConditionGuardV2`
    /// (zero Safe modules; preserves `ADR-029` `E7106` unchanged).
    Tier2SafePresigned = 2,
    /// Safe Path B: explicitly opted-in, manifest-codehash-pinned Safe Sentinel Exit Module
    /// (`ADR-030` targeted `E7106` carve-out).
    Tier2SafeModule = 3,
    /// Plain EOA isolated `hpm-exec` guardian strictly limited to `NativeArg`-enforceable exits
    /// (`E7100` fail-closed otherwise).
    Tier2EoaGuardian = 4,
}

impl GuardianCustodyTier {
    /// Returns the canonical wire discriminant byte (`0..=4`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Tier0UnsignedWebhook => 0,
            Self::Tier1MakinaLeaf => 1,
            Self::Tier2SafePresigned => 2,
            Self::Tier2SafeModule => 3,
            Self::Tier2EoaGuardian => 4,
        }
    }
}

/// `rkyv`-archivable wire representation of [`OverlayPin`] carried inside
/// [`ProtectionTriggerIntent`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct OverlayPinWire {
    /// Numeric EVM chain ID (`1`, `10`, `8453`, `42161`).
    pub chain_id: u64,
    /// Canonical Layer-0 block number.
    pub canonical_block_number: u64,
    /// Canonical Layer-0 block hash.
    pub canonical_block_hash: B256Bytes,
    /// Parent hash of [`Self::canonical_block_hash`].
    pub canonical_parent_hash: B256Bytes,
    /// State root of [`Self::canonical_block_hash`].
    pub canonical_state_root: B256Bytes,
    /// `None` for canonical Layer 0; `Some(k)` for preconfirmation subblock index `k`.
    pub preconf_index: Option<u32>,
    /// Effective Unix timestamp in seconds.
    pub effective_timestamp: u64,
    /// Optional sub-second Unix timestamp in milliseconds.
    pub effective_timestamp_ms: Option<u64>,
    /// Effective EIP-1559 base fee per gas in wei.
    pub effective_base_fee_wei: u128,
    /// Verified block `PREVRANDAO` / `mixHash` (`FC-08`).
    pub prevrandao: B256Bytes,
    /// Monotonic reorg epoch.
    pub reorg_epoch: u64,
}

impl From<OverlayPin> for OverlayPinWire {
    fn from(pin: OverlayPin) -> Self {
        Self {
            chain_id: pin.chain.chain_id().0,
            canonical_block_number: pin.canonical_block_number,
            canonical_block_hash: B256Bytes::from(pin.canonical_block_hash),
            canonical_parent_hash: B256Bytes::from(pin.canonical_parent_hash),
            canonical_state_root: B256Bytes::from(pin.canonical_state_root),
            preconf_index: pin.preconf_index,
            effective_timestamp: pin.effective_timestamp,
            effective_timestamp_ms: pin.effective_timestamp_ms,
            effective_base_fee_wei: pin.effective_base_fee_wei,
            prevrandao: B256Bytes::from(pin.prevrandao),
            reorg_epoch: pin.reorg_epoch,
        }
    }
}

impl TryFrom<OverlayPinWire> for OverlayPin {
    type Error = ExExCoreError;

    fn try_from(wire: OverlayPinWire) -> Result<Self, Self::Error> {
        let chain = Chain::from_chain_id(wire.chain_id)?;
        Ok(Self {
            chain,
            canonical_block_number: wire.canonical_block_number,
            canonical_block_hash: wire.canonical_block_hash.to_b256(),
            canonical_parent_hash: wire.canonical_parent_hash.to_b256(),
            canonical_state_root: wire.canonical_state_root.to_b256(),
            preconf_index: wire.preconf_index,
            effective_timestamp: wire.effective_timestamp,
            effective_timestamp_ms: wire.effective_timestamp_ms,
            effective_base_fee_wei: wire.effective_base_fee_wei,
            prevrandao: wire.prevrandao.to_b256(),
            reorg_epoch: wire.reorg_epoch,
        })
    }
}

/// Authenticated, zero-custody protection trigger intent emitted by `hpm-exex-sentinel` to the
/// isolated out-of-process `hpm-exec` guardian daemon over `/run/hpm/sentinel-exec.sock`
/// (`SPEC-14 §3.6 & §5.3`).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ProtectionTriggerIntent {
    /// Strictly increasing 1-based monotonic anti-replay sequence counter.
    pub intent_seq: u64,
    /// Numeric EVM chain ID (must match `overlay_pin.chain_id`).
    pub chain_id: u64,
    /// Exact `FC-08` overlay pin at which the threat and exit were simulated.
    pub overlay_pin: OverlayPinWire,
    /// Deterministic digest identifying the authorizing `policy "protect"` declaration.
    pub policy_id: B256Bytes,
    /// Holder custody account address (`recipient == holder` or mandate-listed recipient).
    pub holder: AddressBytes,
    /// Deterministic key identifying the protected position.
    pub position_key: B256Bytes,
    /// Confirmation tier governing anti-bait multiplier `M_tier`.
    pub confirmation_tier: GuardianConfirmationTier,
    /// Custody execution path authorized by the protection policy.
    pub custody_tier: GuardianCustodyTier,
    /// BLAKE3 digest over the deterministic trigger evidence bundle.
    pub trigger_evidence_blake3: B256Bytes,
    /// Optional threat transaction hash (populated for mempool/subblock triggers).
    pub threat_tx_hash: Option<B256Bytes>,
    /// Exact digest of the pre-computed `HotExitPlan` / `SealedExecutable` artifact.
    pub exit_plan_digest: B256Bytes,
    /// Authorized unwind percentage in basis points (`1..=10_000`).
    pub unwind_pct_bps: u16,
    /// Maximum allowable priority fee / builder bribe in native wei (from `hpm-kernel` `(I3)`).
    pub c_bribe_max_wei: u128,
    /// Short hard expiry timestamp in Unix seconds (MUST satisfy `now <= expires_at <= now + 12`).
    pub expires_at_unix_secs: u64,
    /// Selected L1 atomic bundle or L2 PGA inclusion conditioning mode.
    pub bundle_conditioning: BundleConditioningMode,
    /// Optional RFC-4122 builder `replacementUuid` for L1 bundle cancellation on reorg.
    pub replacement_uuid: Option<[u8; 16]>,
    /// Session-scoped RFC-2104 HMAC-SHA256 tag over canonical intent bytes (NOT an EVM signature).
    pub ipc_auth_hmac: [u8; 32],
}

impl ProtectionTriggerIntent {
    /// Exact archived byte size of [`ProtectionTriggerIntent`] (`496` bytes).
    pub const ARCHIVED_LEN: usize = size_of::<ArchivedProtectionTriggerIntent>();

    /// Serializes this intent with `rkyv 0.8.18` directly into caller-provided `dst` with zero
    /// heap allocations and zero `Arena` scratch space, returning the encoded byte slice.
    ///
    /// The encoded bytes are bit-for-bit identical to [`crate::ipc::rkyv_to_aligned_bytes`].
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if `rkyv` serialization fails.
    pub fn encode_rkyv_into<'a>(
        &self,
        dst: &'a mut [u8; Self::ARCHIVED_LEN],
    ) -> Result<&'a [u8], ExExCoreError> {
        let mut serializer = Serializer::new(Buffer::from(dst.as_mut_slice()), (), ());
        rkyv::api::serialize_using::<_, RkyvError>(self, &mut serializer).map_err(|err| {
            ExExCoreError::Bytecheck(format!("serialize ProtectionTriggerIntent: {err}"))
        })?;
        let written = serializer.into_writer().len();
        dst.get(..written).ok_or_else(|| {
            ExExCoreError::Bytecheck(
                "serialized ProtectionTriggerIntent length exceeds ARCHIVED_LEN".to_owned(),
            )
        })
    }

    /// Serializes this intent into an exact-capacity 16-byte-aligned [`AlignedVec<16>`] without
    /// allocating an `rkyv` `Arena` or performing buffer reallocations.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if `rkyv` serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, ExExCoreError> {
        let mut serializer =
            Serializer::new(AlignedVec::<16>::with_capacity(Self::ARCHIVED_LEN), (), ());
        rkyv::api::serialize_using::<_, RkyvError>(self, &mut serializer).map_err(|err| {
            ExExCoreError::Bytecheck(format!("serialize ProtectionTriggerIntent: {err}"))
        })?;
        Ok(serializer.into_writer())
    }
}

/// Authenticated reorg cancellation notice sent to the isolated `hpm-exec` guardian
/// (`SPEC-14 §2.4`).
///
/// Instructs the guardian to cancel unmined L1 builder bundles (`replacementUuid`) and replace
/// stale unconfirmed exits tied to `orphaned_block_hash`.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ProtectionIntentCancel {
    /// Strictly increasing 1-based monotonic anti-replay sequence counter.
    pub intent_seq: u64,
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Newly incremented reorg epoch triggering this cancellation.
    pub reorg_epoch: u64,
    /// Orphaned block hash whose pending intents must be cancelled.
    pub orphaned_block_hash: B256Bytes,
    /// Builder `replacementUuid` values to cancel on Ethereum L1 relays.
    pub replacement_uuids: Vec<[u8; 16]>,
    /// Short hard expiry timestamp in Unix seconds (MUST satisfy `now <= expires_at <= now + 12`).
    pub expires_at_unix_secs: u64,
    /// Session-scoped RFC-2104 HMAC-SHA256 tag over canonical cancel bytes.
    pub ipc_auth_hmac: [u8; 32],
}

/// Outcome status returned by the isolated `hpm-exec` guardian in [`ProtectionIntentAck`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum GuardianIntentStatus {
    /// Intent authenticated and queued for independent `evm2` re-simulation and gating.
    Accepted = 0,
    /// Intent passed independent `evm2` + `verify_executable_gate` and was submitted to rail.
    Submitted = 1,
    /// Pending intent/bundle was cancelled cleanly upon reorg notice.
    Cancelled = 2,
    /// Rejected due to `SO_PEERCRED` or HMAC-SHA256 authentication failure (`E9130`).
    RejectedAuth = 3,
    /// Rejected because `expires_at_unix_secs` was expired or exceeded `+12s` TTL bound (`E9130`).
    RejectedExpired = 4,
    /// Rejected because `intent_seq` was zero or non-monotonic replay (`E9130`).
    RejectedReplay = 5,
    /// Rejected by independent `hpm-exec` `evm2` re-simulation or `verify_executable_gate`.
    RejectedGateFailed = 6,
    /// Rejected because the pinned block hash was superseded by a canonical reorg.
    RejectedReorged = 7,
}

/// Structured acknowledgment returned by the isolated `hpm-exec` guardian daemon over
/// `/run/hpm/sentinel-exec.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ProtectionIntentAck {
    /// Echoed monotonic `intent_seq`.
    pub intent_seq: u64,
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Structured guardian decision status.
    pub status: GuardianIntentStatus,
    /// Optional numeric HPM diagnostic code (e.g., `9130`, `7100`, `7106`, `8102`).
    pub diag_code: Option<u16>,
    /// Submitted transaction or bundle hash when `status == GuardianIntentStatus::Submitted`.
    pub tx_hash: Option<B256Bytes>,
    /// Concise human-readable status or rejection reason.
    pub detail: String,
}

impl ProtectionIntentAck {
    /// Serializes this guardian acknowledgment into a pre-sized 16-byte-aligned
    /// [`AlignedVec<16>`] without allocating an `rkyv` `Arena` (`ProtectionIntentAck` contains
    /// only fixed fields and `detail: String`, requiring no scratch allocator).
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Bytecheck`] (`E9007`) if `rkyv` serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec<16>, ExExCoreError> {
        // Out-of-line `String` payloads (> 8 bytes) precede the root struct, padded up to
        // `align_of::<ArchivedProtectionIntentAck>()`, so `+ 16` headroom guarantees zero reallocs.
        let cap = size_of::<ArchivedProtectionIntentAck>()
            .saturating_add(self.detail.len())
            .saturating_add(16);
        let mut serializer = Serializer::new(AlignedVec::<16>::with_capacity(cap), (), ());
        rkyv::api::serialize_using::<_, RkyvError>(self, &mut serializer).map_err(|err| {
            ExExCoreError::Bytecheck(format!("serialize ProtectionIntentAck: {err}"))
        })?;
        Ok(serializer.into_writer())
    }
}

/// Validates minimum shared HMAC key length (`>= 32` bytes) and initializes `HmacSha256`.
fn init_hmac(key: &[u8]) -> Result<HmacSha256, ExExCoreError> {
    if key.len() < MIN_GUARDIAN_HMAC_KEY_LEN {
        return Err(ExExCoreError::GuardianAuthFailed(format!(
            "guardian HMAC session key length {} < required minimum {MIN_GUARDIAN_HMAC_KEY_LEN} bytes",
            key.len()
        )));
    }
    HmacSha256::new_from_slice(key)
        .map_err(|err| ExExCoreError::GuardianAuthFailed(format!("HMAC key init failed: {err}")))
}

fn update_opt_u32(mac: &mut HmacSha256, val: Option<u32>) {
    match val {
        Some(v) => {
            mac.update(&[1u8]);
            mac.update(&v.to_le_bytes());
        }
        None => mac.update(&[0u8]),
    }
}

fn update_opt_u64(mac: &mut HmacSha256, val: Option<u64>) {
    match val {
        Some(v) => {
            mac.update(&[1u8]);
            mac.update(&v.to_le_bytes());
        }
        None => mac.update(&[0u8]),
    }
}

fn update_opt_b256(mac: &mut HmacSha256, val: Option<B256Bytes>) {
    match val {
        Some(v) => {
            mac.update(&[1u8]);
            mac.update(&v.0);
        }
        None => mac.update(&[0u8]),
    }
}

fn update_opt_uuid(mac: &mut HmacSha256, val: Option<[u8; 16]>) {
    match val {
        Some(v) => {
            mac.update(&[1u8]);
            mac.update(&v);
        }
        None => mac.update(&[0u8]),
    }
}

/// Computes the canonical RFC-2104 HMAC-SHA256 tag over every authenticated field of `intent`
/// (zero heap allocations, zero cloning, domain-separated via
/// [`GUARDIAN_HMAC_DOMAIN_TRIGGER_V1`]).
///
/// # Errors
///
/// Returns [`ExExCoreError::GuardianAuthFailed`] (`E9130`) if `key` is shorter than
/// [`MIN_GUARDIAN_HMAC_KEY_LEN`].
pub fn compute_trigger_intent_hmac(
    key: &[u8],
    intent: &ProtectionTriggerIntent,
) -> Result<[u8; 32], ExExCoreError> {
    let mut mac = init_hmac(key)?;
    mac.update(GUARDIAN_HMAC_DOMAIN_TRIGGER_V1);
    mac.update(&intent.intent_seq.to_le_bytes());
    mac.update(&intent.chain_id.to_le_bytes());

    // Canonical OverlayPinWire fields.
    let pin = &intent.overlay_pin;
    mac.update(&pin.chain_id.to_le_bytes());
    mac.update(&pin.canonical_block_number.to_le_bytes());
    mac.update(&pin.canonical_block_hash.0);
    mac.update(&pin.canonical_parent_hash.0);
    mac.update(&pin.canonical_state_root.0);
    update_opt_u32(&mut mac, pin.preconf_index);
    mac.update(&pin.effective_timestamp.to_le_bytes());
    update_opt_u64(&mut mac, pin.effective_timestamp_ms);
    mac.update(&pin.effective_base_fee_wei.to_le_bytes());
    mac.update(&pin.prevrandao.0);
    mac.update(&pin.reorg_epoch.to_le_bytes());

    mac.update(&intent.policy_id.0);
    mac.update(&intent.holder.0);
    mac.update(&intent.position_key.0);
    mac.update(&[intent.confirmation_tier.as_u8()]);
    mac.update(&[intent.custody_tier.as_u8()]);
    mac.update(&intent.trigger_evidence_blake3.0);
    update_opt_b256(&mut mac, intent.threat_tx_hash);
    mac.update(&intent.exit_plan_digest.0);
    mac.update(&intent.unwind_pct_bps.to_le_bytes());
    mac.update(&intent.c_bribe_max_wei.to_le_bytes());
    mac.update(&intent.expires_at_unix_secs.to_le_bytes());
    mac.update(&[intent.bundle_conditioning.as_u8()]);
    update_opt_uuid(&mut mac, intent.replacement_uuid);

    let out = mac.finalize().into_bytes();
    let mut tag = [0u8; 32];
    tag.copy_from_slice(out.as_slice());
    Ok(tag)
}

/// Computes the canonical RFC-2104 HMAC-SHA256 tag over every authenticated field of `cancel`
/// (domain-separated via [`GUARDIAN_HMAC_DOMAIN_CANCEL_V1`]).
///
/// # Errors
///
/// Returns [`ExExCoreError::GuardianAuthFailed`] (`E9130`) if `key` is shorter than
/// [`MIN_GUARDIAN_HMAC_KEY_LEN`].
pub fn compute_intent_cancel_hmac(
    key: &[u8],
    cancel: &ProtectionIntentCancel,
) -> Result<[u8; 32], ExExCoreError> {
    let mut mac = init_hmac(key)?;
    mac.update(GUARDIAN_HMAC_DOMAIN_CANCEL_V1);
    mac.update(&cancel.intent_seq.to_le_bytes());
    mac.update(&cancel.chain_id.to_le_bytes());
    mac.update(&cancel.reorg_epoch.to_le_bytes());
    mac.update(&cancel.orphaned_block_hash.0);
    let uuid_count = u64::try_from(cancel.replacement_uuids.len()).unwrap_or(u64::MAX);
    mac.update(&uuid_count.to_le_bytes());
    for uuid in &cancel.replacement_uuids {
        mac.update(uuid);
    }
    mac.update(&cancel.expires_at_unix_secs.to_le_bytes());

    let out = mac.finalize().into_bytes();
    let mut tag = [0u8; 32];
    tag.copy_from_slice(out.as_slice());
    Ok(tag)
}

/// Signs `intent` in place by computing and setting [`ProtectionTriggerIntent::ipc_auth_hmac`].
///
/// # Errors
///
/// Returns [`ExExCoreError::GuardianAuthFailed`] (`E9130`) if `key` is shorter than
/// [`MIN_GUARDIAN_HMAC_KEY_LEN`].
pub fn sign_trigger_intent(
    key: &[u8],
    intent: &mut ProtectionTriggerIntent,
) -> Result<(), ExExCoreError> {
    intent.ipc_auth_hmac = compute_trigger_intent_hmac(key, intent)?;
    Ok(())
}

/// Signs `cancel` in place by computing and setting [`ProtectionIntentCancel::ipc_auth_hmac`].
///
/// # Errors
///
/// Returns [`ExExCoreError::GuardianAuthFailed`] (`E9130`) if `key` is shorter than
/// [`MIN_GUARDIAN_HMAC_KEY_LEN`].
pub fn sign_intent_cancel(
    key: &[u8],
    cancel: &mut ProtectionIntentCancel,
) -> Result<(), ExExCoreError> {
    cancel.ipc_auth_hmac = compute_intent_cancel_hmac(key, cancel)?;
    Ok(())
}

fn verify_seq_and_ttl(
    intent_seq: u64,
    expires_at_unix_secs: u64,
    now_unix_secs: u64,
    last_accepted_seq: Option<u64>,
) -> Result<(), ExExCoreError> {
    if intent_seq == 0 {
        return Err(ExExCoreError::GuardianAuthFailed(
            "intent_seq must be >= 1".to_owned(),
        ));
    }
    if let Some(prev) = last_accepted_seq
        && intent_seq <= prev
    {
        return Err(ExExCoreError::GuardianAuthFailed(format!(
            "replayed or non-monotonic intent_seq {intent_seq} <= last_accepted {prev}"
        )));
    }
    if expires_at_unix_secs < now_unix_secs {
        return Err(ExExCoreError::GuardianAuthFailed(format!(
            "guardian intent expired: expires_at={expires_at_unix_secs} < now={now_unix_secs}"
        )));
    }
    let max_allowed_expiry = now_unix_secs.saturating_add(MAX_GUARDIAN_INTENT_TTL_SECS);
    if expires_at_unix_secs > max_allowed_expiry {
        return Err(ExExCoreError::GuardianAuthFailed(format!(
            "guardian intent TTL exceeds +{MAX_GUARDIAN_INTENT_TTL_SECS}s ceiling: expires_at={expires_at_unix_secs} > max={max_allowed_expiry}"
        )));
    }
    Ok(())
}

/// Verifies a [`ProtectionTriggerIntent`] fail-closed:
/// 1. Validates constant-time RFC-2104 HMAC-SHA256 (`subtle::ConstantTimeEq`).
/// 2. Validates `intent_seq >= 1` and strictly `> last_accepted_seq` (anti-replay).
/// 3. Validates `now_unix_secs <= expires_at_unix_secs <= now_unix_secs + 12` (`SPEC-14 §3.6`).
/// 4. Validates structural coherence (`overlay_pin.chain_id == chain_id`, supported chain ID, and
///    `1 <= unwind_pct_bps <= 10_000`).
///
/// # Errors
///
/// Returns [`ExExCoreError::GuardianAuthFailed`] (`E9130`) on any failed check.
pub fn verify_trigger_intent(
    key: &[u8],
    intent: &ProtectionTriggerIntent,
    now_unix_secs: u64,
    last_accepted_seq: Option<u64>,
) -> Result<(), ExExCoreError> {
    let expected = compute_trigger_intent_hmac(key, intent)?;
    if !bool::from(expected.ct_eq(&intent.ipc_auth_hmac)) {
        return Err(ExExCoreError::GuardianAuthFailed(
            "ProtectionTriggerIntent HMAC-SHA256 verification failed".to_owned(),
        ));
    }
    verify_seq_and_ttl(
        intent.intent_seq,
        intent.expires_at_unix_secs,
        now_unix_secs,
        last_accepted_seq,
    )?;
    if intent.overlay_pin.chain_id != intent.chain_id {
        return Err(ExExCoreError::GuardianAuthFailed(format!(
            "intent chain_id {} != overlay_pin.chain_id {}",
            intent.chain_id, intent.overlay_pin.chain_id
        )));
    }
    if Chain::from_chain_id(intent.chain_id).is_err() {
        return Err(ExExCoreError::GuardianAuthFailed(format!(
            "unsupported guardian intent chain_id {}",
            intent.chain_id
        )));
    }
    if intent.unwind_pct_bps == 0 || intent.unwind_pct_bps > MAX_UNWIND_PCT_BPS {
        return Err(ExExCoreError::GuardianAuthFailed(format!(
            "invalid unwind_pct_bps {} (allowed 1..={MAX_UNWIND_PCT_BPS})",
            intent.unwind_pct_bps
        )));
    }
    Ok(())
}

/// Verifies a [`ProtectionIntentCancel`] fail-closed (constant-time HMAC-SHA256, monotonic
/// `intent_seq`, bounded `+12s` TTL, and supported `chain_id`).
///
/// # Errors
///
/// Returns [`ExExCoreError::GuardianAuthFailed`] (`E9130`) on any failed check.
pub fn verify_intent_cancel(
    key: &[u8],
    cancel: &ProtectionIntentCancel,
    now_unix_secs: u64,
    last_accepted_seq: Option<u64>,
) -> Result<(), ExExCoreError> {
    let expected = compute_intent_cancel_hmac(key, cancel)?;
    if !bool::from(expected.ct_eq(&cancel.ipc_auth_hmac)) {
        return Err(ExExCoreError::GuardianAuthFailed(
            "ProtectionIntentCancel HMAC-SHA256 verification failed".to_owned(),
        ));
    }
    verify_seq_and_ttl(
        cancel.intent_seq,
        cancel.expires_at_unix_secs,
        now_unix_secs,
        last_accepted_seq,
    )?;
    if Chain::from_chain_id(cancel.chain_id).is_err() {
        return Err(ExExCoreError::GuardianAuthFailed(format!(
            "unsupported guardian cancel chain_id {}",
            cancel.chain_id
        )));
    }
    Ok(())
}

/// Stateful monotonic sequence tracker enforcing strict anti-replay across both
/// [`ProtectionTriggerIntent`] and [`ProtectionIntentCancel`] messages.
///
/// Stores ZERO secret keys; callers supply the session HMAC secret slice on each verification
/// call. Advances [`Self::last_accepted_seq`] ONLY after every authentication, TTL, and coherence
/// check succeeds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GuardianIntentVerifier {
    last_accepted_seq: Option<u64>,
}

impl GuardianIntentVerifier {
    /// Creates a verifier seeded with an optional durably persisted `last_accepted_seq` from
    /// `redb`.
    #[must_use]
    pub const fn new(last_accepted_seq: Option<u64>) -> Self {
        Self { last_accepted_seq }
    }

    /// Returns the highest accepted `intent_seq` observed so far.
    #[must_use]
    pub const fn last_accepted_seq(&self) -> Option<u64> {
        self.last_accepted_seq
    }

    /// Verifies `intent` and advances [`Self::last_accepted_seq`] iff all checks pass.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::GuardianAuthFailed`] (`E9130`) without advancing sequence state.
    pub fn verify_and_advance_trigger(
        &mut self,
        key: &[u8],
        intent: &ProtectionTriggerIntent,
        now_unix_secs: u64,
    ) -> Result<(), ExExCoreError> {
        verify_trigger_intent(key, intent, now_unix_secs, self.last_accepted_seq)?;
        self.last_accepted_seq = Some(intent.intent_seq);
        Ok(())
    }

    /// Verifies `cancel` and advances [`Self::last_accepted_seq`] iff all checks pass.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::GuardianAuthFailed`] (`E9130`) without advancing sequence state.
    pub fn verify_and_advance_cancel(
        &mut self,
        key: &[u8],
        cancel: &ProtectionIntentCancel,
        now_unix_secs: u64,
    ) -> Result<(), ExExCoreError> {
        verify_intent_cancel(key, cancel, now_unix_secs, self.last_accepted_seq)?;
        self.last_accepted_seq = Some(cancel.intent_seq);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{deserialize_rkyv_payload, rkyv_to_aligned_bytes};
    use alloy_primitives::B256;
    use hpm_domain::DiagCode;

    const TEST_KEY: [u8; 32] = [0x42u8; 32];
    const WRONG_KEY: [u8; 32] = [0x24u8; 32];
    const NOW: u64 = 1_793_901_800;

    fn sample_intent(seq: u64, expires_at: u64) -> ProtectionTriggerIntent {
        let pin = OverlayPin {
            chain: Chain::Base,
            canonical_block_number: 25_000_001,
            canonical_block_hash: B256::repeat_byte(0xAA),
            canonical_parent_hash: B256::repeat_byte(0x99),
            canonical_state_root: B256::repeat_byte(0xBB),
            preconf_index: None,
            effective_timestamp: NOW,
            effective_timestamp_ms: Some(NOW.saturating_mul(1_000)),
            effective_base_fee_wei: 50_000_000,
            prevrandao: B256::repeat_byte(0xCC),
            reorg_epoch: 1,
        };
        ProtectionTriggerIntent {
            intent_seq: seq,
            chain_id: Chain::Base.chain_id().0,
            overlay_pin: OverlayPinWire::from(pin),
            policy_id: B256Bytes([0x11; 32]),
            holder: AddressBytes([0x22; 20]),
            position_key: B256Bytes([0x33; 32]),
            confirmation_tier: GuardianConfirmationTier::from(
                ConfirmationTier::Tier2CanonicalBlock,
            ),
            custody_tier: GuardianCustodyTier::Tier2SafePresigned,
            trigger_evidence_blake3: B256Bytes([0x44; 32]),
            threat_tx_hash: Some(B256Bytes([0x55; 32])),
            exit_plan_digest: B256Bytes([0x66; 32]),
            unwind_pct_bps: 10_000,
            c_bribe_max_wei: 5_000_000_000_000_000,
            expires_at_unix_secs: expires_at,
            bundle_conditioning: BundleConditioningMode::L2SequencerPga,
            replacement_uuid: Some([0x77; 16]),
            ipc_auth_hmac: [0u8; 32],
        }
    }

    #[test]
    fn trigger_intent_hmac_sign_verify_rkyv_and_replay_rejection() {
        let mut verifier = GuardianIntentVerifier::new(None);
        let mut intent = sample_intent(1, NOW.saturating_add(MAX_GUARDIAN_INTENT_TTL_SECS));
        sign_trigger_intent(&TEST_KEY, &mut intent).expect("sign trigger intent");

        // Round-trip through rkyv + bytecheck.
        let encoded = rkyv_to_aligned_bytes(&intent).expect("encode trigger intent");
        let decoded: ProtectionTriggerIntent =
            deserialize_rkyv_payload(&encoded).expect("decode trigger intent");
        assert_eq!(decoded, intent);

        // First verification succeeds and advances sequence.
        verifier
            .verify_and_advance_trigger(&TEST_KEY, &decoded, NOW)
            .expect("verify trigger intent");
        assert_eq!(verifier.last_accepted_seq(), Some(1));

        // Exact replay fails with E9130.
        let replay_err = verifier
            .verify_and_advance_trigger(&TEST_KEY, &decoded, NOW)
            .unwrap_err();
        assert_eq!(replay_err.diag_code(), DiagCode::E9130);

        // Wrong key fails with E9130.
        let mut next = sample_intent(2, NOW.saturating_add(5));
        sign_trigger_intent(&TEST_KEY, &mut next).expect("sign next trigger");
        let wrong_key_err = verifier
            .verify_and_advance_trigger(&WRONG_KEY, &next, NOW)
            .unwrap_err();
        assert_eq!(wrong_key_err.diag_code(), DiagCode::E9130);
        assert_eq!(verifier.last_accepted_seq(), Some(1));

        // Short key (< 32 B) fails closed with E9130.
        let short_err = sign_trigger_intent(&[0x11; 16], &mut next).unwrap_err();
        assert_eq!(short_err.diag_code(), DiagCode::E9130);

        // Tampering any field invalidates HMAC with E9130.
        let mut tampered = next.clone();
        tampered.c_bribe_max_wei = tampered.c_bribe_max_wei.saturating_add(1);
        let tamper_err = verifier
            .verify_and_advance_trigger(&TEST_KEY, &tampered, NOW)
            .unwrap_err();
        assert_eq!(tamper_err.diag_code(), DiagCode::E9130);

        // Tampering overlay_pin.reorg_epoch invalidates HMAC with E9130.
        let mut tampered_pin = next;
        tampered_pin.overlay_pin.reorg_epoch =
            tampered_pin.overlay_pin.reorg_epoch.saturating_add(1);
        assert_eq!(
            verifier
                .verify_and_advance_trigger(&TEST_KEY, &tampered_pin, NOW)
                .unwrap_err()
                .diag_code(),
            DiagCode::E9130
        );

        // Cancel message advances the shared monotonic sequence space cleanly.
        let mut cancel = ProtectionIntentCancel {
            intent_seq: 2,
            chain_id: Chain::Base.chain_id().0,
            reorg_epoch: 2,
            orphaned_block_hash: B256Bytes([0xAA; 32]),
            replacement_uuids: vec![[0x77; 16]],
            expires_at_unix_secs: NOW.saturating_add(4),
            ipc_auth_hmac: [0u8; 32],
        };
        sign_intent_cancel(&TEST_KEY, &mut cancel).expect("sign cancel");
        verifier
            .verify_and_advance_cancel(&TEST_KEY, &cancel, NOW)
            .expect("verify cancel");
        assert_eq!(verifier.last_accepted_seq(), Some(2));

        // Ack round-trips through rkyv cleanly.
        let ack = ProtectionIntentAck {
            intent_seq: 2,
            chain_id: Chain::Base.chain_id().0,
            status: GuardianIntentStatus::Cancelled,
            diag_code: None,
            tx_hash: None,
            detail: "cancelled stale bundle".to_owned(),
        };
        let ack_bytes = rkyv_to_aligned_bytes(&ack).expect("encode ack");
        let ack_decoded: ProtectionIntentAck =
            deserialize_rkyv_payload(&ack_bytes).expect("decode ack");
        assert_eq!(ack, ack_decoded);
    }

    #[test]
    fn guardian_rejects_expired_and_over_ttl_12s_and_zero_seq() {
        let mut verifier = GuardianIntentVerifier::new(None);

        // Over +12s horizon -> E9130.
        let mut too_long = sample_intent(
            1,
            NOW.saturating_add(MAX_GUARDIAN_INTENT_TTL_SECS)
                .saturating_add(1),
        );
        sign_trigger_intent(&TEST_KEY, &mut too_long).expect("sign too_long");
        let over_err = verifier
            .verify_and_advance_trigger(&TEST_KEY, &too_long, NOW)
            .unwrap_err();
        assert_eq!(over_err.diag_code(), DiagCode::E9130);

        // Already expired -> E9130.
        let mut expired = sample_intent(1, NOW.saturating_sub(1));
        sign_trigger_intent(&TEST_KEY, &mut expired).expect("sign expired");
        let exp_err = verifier
            .verify_and_advance_trigger(&TEST_KEY, &expired, NOW)
            .unwrap_err();
        assert_eq!(exp_err.diag_code(), DiagCode::E9130);

        // Zero intent_seq -> E9130.
        let mut zero_seq = sample_intent(0, NOW.saturating_add(5));
        sign_trigger_intent(&TEST_KEY, &mut zero_seq).expect("sign zero_seq");
        let seq_err = verifier
            .verify_and_advance_trigger(&TEST_KEY, &zero_seq, NOW)
            .unwrap_err();
        assert_eq!(seq_err.diag_code(), DiagCode::E9130);

        assert_eq!(verifier.last_accepted_seq(), None);

        // ConfirmationTier round-trip.
        for tier in [
            ConfirmationTier::Tier0UnconfirmedMempool,
            ConfirmationTier::Tier1SequencerPreconf,
            ConfirmationTier::Tier2CanonicalBlock,
        ] {
            let wire = GuardianConfirmationTier::from(tier);
            assert_eq!(ConfirmationTier::from(wire), tier);
        }
    }

    proptest::proptest! {
        #[test]
        fn guardian_hmac_rejects_any_tag_bit_flip_or_over_ttl(
            seq in 1u64..1_000_000,
            ttl_secs in 0u64..=30,
            bit_idx in 0usize..256,
        ) {
            let mut intent = sample_intent(seq, NOW.saturating_add(ttl_secs));
            sign_trigger_intent(&TEST_KEY, &mut intent).expect("sign");

            let verify_res = verify_trigger_intent(&TEST_KEY, &intent, NOW, None);
            if ttl_secs <= MAX_GUARDIAN_INTENT_TTL_SECS {
                proptest::prop_assert!(verify_res.is_ok());
            } else {
                let err = verify_res.unwrap_err();
                proptest::prop_assert_eq!(err.diag_code(), DiagCode::E9130);
            }

            // Flip one bit in the HMAC tag -> MUST always fail with E9130.
            let mut bad = intent;
            let byte_pos = bit_idx >> 3;
            let mask = 1u8 << (bit_idx & 7);
            if let Some(slot) = bad.ipc_auth_hmac.get_mut(byte_pos) {
                *slot ^= mask;
            }
            let flip_err = verify_trigger_intent(&TEST_KEY, &bad, NOW, None).unwrap_err();
            proptest::prop_assert_eq!(flip_err.diag_code(), DiagCode::E9130);
        }
    }

    #[test]
    fn trigger_intent_zero_alloc_rkyv_matches_reference_across_options_enums_and_dirty_buffers() {
        let tiers = [
            GuardianConfirmationTier::Tier0UnconfirmedMempool,
            GuardianConfirmationTier::Tier1SequencerPreconf,
            GuardianConfirmationTier::Tier2CanonicalBlock,
        ];
        let custodies = [
            GuardianCustodyTier::Tier0UnsignedWebhook,
            GuardianCustodyTier::Tier1MakinaLeaf,
            GuardianCustodyTier::Tier2SafePresigned,
            GuardianCustodyTier::Tier2SafeModule,
            GuardianCustodyTier::Tier2EoaGuardian,
        ];
        let modes = [
            BundleConditioningMode::L1AtomicBackrun,
            BundleConditioningMode::L1AtomicFrontrunIfPreserving,
            BundleConditioningMode::L1PrivateStandaloneCredible,
            BundleConditioningMode::L2SequencerPga,
        ];

        // Cover all 2^4 = 16 Option<T> combinations alongside every enum variant.
        for mask in 0u8..16 {
            let mut intent = sample_intent(
                u64::from(mask).saturating_add(1),
                NOW.saturating_add(MAX_GUARDIAN_INTENT_TTL_SECS),
            );
            intent.overlay_pin.preconf_index = ((mask & 1) != 0).then_some(7);
            intent.overlay_pin.effective_timestamp_ms =
                ((mask & 2) != 0).then_some(NOW.saturating_mul(1_000).saturating_add(250));
            intent.threat_tx_hash = ((mask & 4) != 0).then_some(B256Bytes([0x5A; 32]));
            intent.replacement_uuid = ((mask & 8) != 0).then_some([0xA5; 16]);
            intent.confirmation_tier = tiers
                .get(usize::from(mask) % tiers.len())
                .copied()
                .expect("tier index in bounds");
            intent.custody_tier = custodies
                .get(usize::from(mask) % custodies.len())
                .copied()
                .expect("custody index in bounds");
            intent.bundle_conditioning = modes
                .get(usize::from(mask) % modes.len())
                .copied()
                .expect("mode index in bounds");
            sign_trigger_intent(&TEST_KEY, &mut intent).expect("sign intent");

            let reference = rkyv_to_aligned_bytes(&intent).expect("ref encode");
            assert_eq!(reference.len(), ProtectionTriggerIntent::ARCHIVED_LEN);

            let aligned = intent.to_rkyv_bytes().expect("to_rkyv_bytes");
            assert_eq!(aligned.as_slice(), reference.as_slice());

            // Pre-fill stack buffer with 0xFF to prove zero stale-byte leakage in padding/None slots.
            let mut dirty_buf = [0xFFu8; ProtectionTriggerIntent::ARCHIVED_LEN];
            let encoded = intent
                .encode_rkyv_into(&mut dirty_buf)
                .expect("encode_rkyv_into dirty");
            assert_eq!(encoded, reference.as_slice());

            // Also verify writing through an unaligned byte offset (offset +1).
            let mut unaligned_storage = [0xAAu8; ProtectionTriggerIntent::ARCHIVED_LEN + 1];
            let unaligned_arr: &mut [u8; ProtectionTriggerIntent::ARCHIVED_LEN] = unaligned_storage
                .get_mut(1..)
                .expect("unaligned slice")
                .try_into()
                .expect("exact unaligned array slice");
            let unaligned_encoded = intent
                .encode_rkyv_into(unaligned_arr)
                .expect("encode_rkyv_into unaligned");
            assert_eq!(unaligned_encoded, reference.as_slice());

            let decoded: ProtectionTriggerIntent =
                deserialize_rkyv_payload(&aligned).expect("roundtrip decode");
            assert_eq!(decoded, intent);
        }
    }

    #[test]
    fn intent_ack_zero_arena_rkyv_matches_reference_across_detail_lengths_and_variants() {
        let statuses = [
            GuardianIntentStatus::Accepted,
            GuardianIntentStatus::Submitted,
            GuardianIntentStatus::Cancelled,
            GuardianIntentStatus::RejectedAuth,
            GuardianIntentStatus::RejectedExpired,
            GuardianIntentStatus::RejectedReplay,
            GuardianIntentStatus::RejectedGateFailed,
            GuardianIntentStatus::RejectedReorged,
        ];
        let long_detail = "guardian-rejection-".repeat(220);
        let details = [
            "",
            "ok",
            "1234567",
            "12345678",
            "123456789",
            "submitted via base sequencer pga rail",
            "utf8-✓-🚀-boundary-check",
            long_detail.as_str(),
        ];

        for (idx, (&status, &detail)) in statuses.iter().zip(details.iter()).enumerate() {
            let ack = ProtectionIntentAck {
                intent_seq: u64::try_from(idx).unwrap_or(0).saturating_add(1),
                chain_id: Chain::Base.chain_id().0,
                status,
                diag_code: ((idx & 1) != 0).then_some(9130),
                tx_hash: ((idx & 2) != 0).then_some(B256Bytes([0xEE; 32])),
                detail: detail.to_owned(),
            };
            let reference = rkyv_to_aligned_bytes(&ack).expect("ref ack encode");
            let fast = ack.to_rkyv_bytes().expect("fast ack encode");
            assert_eq!(fast.as_slice(), reference.as_slice());

            let decoded: ProtectionIntentAck =
                deserialize_rkyv_payload(&fast).expect("roundtrip ack decode");
            assert_eq!(decoded, ack);
        }
    }
}
