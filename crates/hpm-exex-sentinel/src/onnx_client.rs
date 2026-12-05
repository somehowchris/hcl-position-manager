//! Two-tier raw-bytes ONNX tensor encoder, fail-safe `HPMX` UDS client, and `INV-SENT-07`
//! policy-clamped probability modulator (`SPEC-14 §4.1–§4.3`, `E9120..=E9122`, `W9150`, `W9151`,
//! `W9155`).
//!
//! Strictly ZERO floating-point arithmetic (`f32`/`f64`), ZERO `unsafe`, ZERO `dyn`:
//! - **Tier A (`TierAInferenceRequest`, `6,272` B):** Dual-window raw `calldata_tokens` (`768`
//!   head + `TRUNC_SEP` + `255` tail), raw `target_code_tokens` (`1536` head + `TRUNC_SEP` +
//!   `511` tail), and 32 deterministic integer + 18-opcode features (catching empty-calldata `0x`
//!   fresh wrapper exploits!).
//! - **Tier B (`TierBInferenceRequest`, `18,688` B):** Deterministically prioritized top-32
//!   internal `HpmInspector::CallFrame` raw payloads (`192` head + `TRUNC_SEP` + `63` tail),
//!   16-integer per-frame metadata (with lossless `i32::from_be_bytes` 4-byte selectors), and
//!   64 aggregated `StateDiffSummary` + economic integers (defeating thin wrappers & middle-padding
//!   evasion!).
//! - **Fail-Safe UDS Client:** Hard deadlines (`1.0 ms` Tier A, `3.0 ms` Tier B) over safe
//!   `tokio::net::UnixStream` `HPMX`; any timeout or disconnect degrades gracefully via `W9151`
//!   to deterministic Bloom + `evm2` + 7-trigger mode without ever stalling `FinishedHeight`!
//! - **`INV-SENT-07`:** ONNX verdicts NEVER synthesize calldata, alter recipients/bounds, or
//!   bypass `evm2`, `hpm_kernel::protection_math`, `hpm-exec::gate`, or `HpmPostConditionGuardV2`.

use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, B256, KECCAK256_EMPTY, U256};
use hashbrown::{HashMap, HashSet};
use hpm_domain::CanonicalWriter;
use hpm_exex_core::{
    DEFAULT_ONNX_SOCKET_PATH, ExExCoreError, HPMX_FLAG_ERROR, HPMX_FLAG_REQUEST, HpmxAlignedBuf,
    HpmxHeader, MAX_ONNX_FRAME_BYTES, ONNX_LANE_HEALTH, ONNX_LANE_TIER_A, ONNX_LANE_TIER_B,
    OnnxVerdict, PeerUidAllowlist, SidecarHealthRequest, SidecarHealthResponse,
    TIER_A_CALLDATA_HEAD, TIER_A_CALLDATA_TAIL, TIER_A_CODE_HEAD, TIER_A_CODE_LEN,
    TIER_A_CODE_TAIL, TIER_B_FRAME_CALLDATA_HEAD, TIER_B_FRAME_CALLDATA_TAIL, TIER_B_MAX_FRAMES,
    TierAInferenceRequest, TierBInferenceRequest, decode_onnx_verdict,
    decode_sidecar_error_response, decode_sidecar_health_response, encode_head_tail_into,
    read_hpmx_frame_into, rkyv_to_aligned_bytes, verify_peer_cred, write_hpmx_frame_vectored,
};
use hpm_sim::{CallFrame, CallFrameKind};
use tokio::net::UnixStream;

use crate::error::{OnnxTierLabel, SentinelError, SentinelWarning};
use crate::policy::{OnnxAssistConfig, OnnxAssistMode};
use crate::prefilter::WRAPPER_PROMOTION_MAX_AGE_BLOCKS;
use crate::simulator::StructuralDiffSignals;

/// Default hard wall-clock deadline for Tier-A pre-execution ONNX inference (`1.0 ms`, `SPEC-14 §4.1`).
pub const DEFAULT_TIER_A_TIMEOUT: Duration = Duration::from_micros(1_000);

/// Default hard wall-clock deadline for Tier-B post-`evm2` ONNX inference (`3.0 ms`, `SPEC-14 §4.1`).
pub const DEFAULT_TIER_B_TIMEOUT: Duration = Duration::from_micros(3_000);

/// Default hard wall-clock deadline for sidecar health/manifest verification probes (`50 ms`).
pub const DEFAULT_ONNX_HEALTH_TIMEOUT: Duration = Duration::from_millis(50);

/// 64-entry exact fixed-point Q16 lookup table for `floor(65536 * log2(1 + i / 64))` (`i = 0..64`).
/// Used by zero-float [`integer_log2_q8`] and [`integer_shannon_entropy_bps`].
const LOG2_FRAC_Q16_LUT: [u16; 64] = [
    0, 1_466, 2_909, 4_331, 5_732, 7_113, 8_474, 9_816, 11_139, 12_444, 13_731, 15_002, 16_256,
    17_494, 18_716, 19_922, 21_114, 22_291, 23_454, 24_603, 25_739, 26_861, 27_970, 29_067, 30_152,
    31_224, 32_285, 33_334, 34_372, 35_399, 36_415, 37_421, 38_416, 39_401, 40_376, 41_341, 42_297,
    43_243, 44_180, 45_108, 46_027, 46_938, 47_840, 48_734, 49_619, 50_497, 51_366, 52_228, 53_082,
    53_929, 54_768, 55_600, 56_425, 57_243, 58_054, 58_858, 59_655, 60_446, 61_230, 62_007, 62_779,
    63_544, 64_303, 65_055,
];

/// Computes deterministic zero-float `floor(log2(val) * 65536)` for `val > 0` (`0` for `val == 0`).
#[must_use]
fn integer_log2_q16_u64(val: u64) -> u64 {
    if val <= 1 {
        return 0;
    }
    let msb = 63u32.saturating_sub(val.leading_zeros());
    let frac_idx = if msb >= 6 {
        let shifted = val >> msb.saturating_sub(6);
        usize::try_from(shifted & 63).unwrap_or(0)
    } else {
        let shifted = val << 6u32.saturating_sub(msb);
        usize::try_from(shifted & 63).unwrap_or(0)
    };
    let frac = u64::from(LOG2_FRAC_Q16_LUT.get(frac_idx).copied().unwrap_or(0));
    u64::from(msb).saturating_mul(65_536).saturating_add(frac)
}

/// Computes deterministic zero-float `floor(log2(val) * 256)` (`Q8`) over a full `U256`.
#[must_use]
pub fn integer_log2_q8_u256(val: U256) -> i32 {
    if val <= U256::from(1u64) {
        return 0;
    }
    let bit_len = val.bit_len();
    let msb = bit_len.saturating_sub(1);
    let frac_idx = if msb >= 6 {
        let shifted = val.checked_shr(msb.saturating_sub(6)).unwrap_or(U256::ZERO);
        usize::try_from(shifted & U256::from(63u64)).unwrap_or(0)
    } else {
        let shifted = val
            .checked_shl(6usize.saturating_sub(msb))
            .unwrap_or(U256::ZERO);
        usize::try_from(shifted & U256::from(63u64)).unwrap_or(0)
    };
    let frac_q16 = u32::from(LOG2_FRAC_Q16_LUT.get(frac_idx).copied().unwrap_or(0));
    let frac_q8 = frac_q16 >> 8;
    let msb_u32 = u32::try_from(msb).unwrap_or(255);
    let total = msb_u32.saturating_mul(256).saturating_add(frac_q8);
    i32::try_from(total).unwrap_or(i32::MAX)
}

/// Computes deterministic zero-float `floor(log2(val) * 256)` (`Q8`) for a `u64`.
#[must_use]
pub fn integer_log2_q8_u64(val: u64) -> i32 {
    let q16 = integer_log2_q16_u64(val);
    i32::try_from(q16 >> 8).unwrap_or(i32::MAX)
}

/// Computes deterministic zero-float Shannon byte entropy (`0..=80_000`) AND non-zero byte ratio
/// (`0..=10_000` bps) in a **single pass** over `bytes`.
#[must_use]
pub fn calldata_entropy_and_nonzero_bps(bytes: &[u8]) -> (i32, i32) {
    if bytes.is_empty() {
        return (0, 0);
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        if let Some(slot) = counts.get_mut(usize::from(b)) {
            *slot = slot.saturating_add(1);
        }
    }
    let n_usize = bytes.len();
    let zero_count = usize::try_from(counts[0]).unwrap_or(0);
    let nonzero_count = n_usize.saturating_sub(zero_count);
    let n = u64::try_from(n_usize).unwrap_or(u64::MAX);
    let nonzero_ratio_bps = {
        let num = u64::try_from(nonzero_count)
            .unwrap_or(u64::MAX)
            .saturating_mul(10_000);
        i32::try_from(num.checked_div(n.max(1)).unwrap_or(0)).unwrap_or(10_000)
    };
    if n_usize <= 1 {
        return (0, nonzero_ratio_bps);
    }

    let log2_n_q16 = integer_log2_q16_u64(n);
    let mut weighted_sum: u128 = 0;
    for &c in &counts {
        if c > 1 {
            let c64 = u64::from(c);
            weighted_sum = weighted_sum.saturating_add(
                u128::from(c64).saturating_mul(u128::from(integer_log2_q16_u64(c64))),
            );
        }
    }
    let avg_c_log_q16 = weighted_sum.checked_div(u128::from(n)).unwrap_or(0);
    let entropy_q16 = u128::from(log2_n_q16).saturating_sub(avg_c_log_q16);
    let bps = entropy_q16.saturating_mul(10_000) >> 16;
    let clamped = bps.min(80_000);
    (i32::try_from(clamped).unwrap_or(80_000), nonzero_ratio_bps)
}

/// Computes deterministic zero-float Shannon byte entropy scaled to `0..=80_000` (`bits * 10_000`).
///
/// Exact on uniform `[0..=255]` (`80_000`) and single-byte buffers (`0`).
#[must_use]
pub fn integer_shannon_entropy_bps(bytes: &[u8]) -> i32 {
    calldata_entropy_and_nonzero_bps(bytes).0
}

/// Losslessly packs the leading 4-byte function selector into a signed `i32` bit pattern via
/// `i32::from_be_bytes` (`SPEC-14 §4.2`; returns `0` when `input.len() < 4`).
#[must_use]
pub fn pack_selector_i32(input: &[u8]) -> i32 {
    match input.get(..4) {
        Some(&[b0, b1, b2, b3]) => i32::from_be_bytes([b0, b1, b2, b3]),
        _ => 0,
    }
}

/// Scans EVM bytecode skipping `PUSH1..=PUSH32` (`0x60..=0x7f`) immediate bytes and counts the
/// exact 18 security-relevant opcodes corresponding to `tier_a_meta[14..32]` (`SPEC-14 §4.2`).
#[must_use]
pub fn scan_evm_opcodes_18(bytecode: &[u8]) -> [i32; 18] {
    let mut counts = [0i32; 18];
    let mut pc: usize = 0;
    while let Some(&op) = bytecode.get(pc) {
        let slot_idx = match op {
            0xf4 => Some(0),         // DELEGATECALL
            0xf2 => Some(1),         // CALLCODE
            0xfa => Some(2),         // STATICCALL
            0xf1 => Some(3),         // CALL
            0xf0 => Some(4),         // CREATE
            0xf5 => Some(5),         // CREATE2
            0xff => Some(6),         // SELFDESTRUCT
            0x55 => Some(7),         // SSTORE
            0x5d => Some(8),         // TSTORE
            0x54 => Some(9),         // SLOAD
            0x3f => Some(10),        // EXTCODEHASH
            0x3a => Some(11),        // GASPRICE
            0x41 => Some(12),        // COINBASE
            0x32 => Some(13),        // ORIGIN
            0x44 => Some(14),        // PREVRANDAO
            0x56 | 0x57 => Some(15), // JUMP + JUMPI
            0x63 => Some(16),        // PUSH4
            0xfd => Some(17),        // REVERT
            _ => None,
        };
        if let Some(idx) = slot_idx
            && let Some(slot) = counts.get_mut(idx)
        {
            *slot = slot.saturating_add(1);
        }
        if (0x60..=0x7f).contains(&op) {
            let imm_len = usize::from(op.saturating_sub(0x5f));
            pc = pc.saturating_add(1).saturating_add(imm_len);
        } else {
            pc = pc.saturating_add(1);
        }
    }
    counts
}

/// Bitflags for Tier-A transaction structural attributes (`tier_a_meta[10..=12]`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TierAFlags(u8);

impl TierAFlags {
    /// Transaction is a contract deployment (`to == None`).
    pub const IS_CREATE_TX: u8 = 1 << 0;
    /// Target or sender carries an EIP-7702 (`0xef0100`) delegation designator.
    pub const IS_EIP7702_DELEGATED: u8 = 1 << 1;
    /// Target bytecode hash is manifest-pinned in `contracts/manifest.toml`.
    pub const IS_MANIFEST_PINNED_TARGET: u8 = 1 << 2;

    /// Constructs flags from raw bits.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits & 0x07)
    }

    /// Returns `true` iff `mask` is set.
    #[must_use]
    pub const fn contains(self, mask: u8) -> bool {
        (self.0 & mask) == mask
    }
}

/// Complete inputs for deterministic Tier-A raw-bytes encoding ([`encode_tier_a_request`]).
#[derive(Clone, Copy, Debug)]
pub struct TierAFeatureInput<'a> {
    /// Raw `tx.input` calldata bytes (or initcode for `CREATE` transactions).
    pub calldata: &'a [u8],
    /// Target runtime/implementation bytecode (or initcode for `CREATE`).
    pub target_code: &'a [u8],
    /// Native ETH value transferred in wei.
    pub tx_value_wei: U256,
    /// Transaction gas limit.
    pub gas_limit: u64,
    /// Priority fee ratio relative to base fee in basis points (`priority_fee * 10_000 / base_fee`).
    pub priority_fee_ratio_bps: u32,
    /// Sender transaction nonce.
    pub sender_nonce: u64,
    /// Age of target contract in blocks (capped at `50_000`).
    pub target_age_blocks: u64,
    /// Structural boolean flags (`CREATE`, EIP-7702, manifest-pinned).
    pub flags: TierAFlags,
    /// Bitmask indicating watched pool/vault/oracle/proxy hit flags from Stage-1.
    pub touches_watched_pool_bitmap: u32,
}

const TIER_A_CODE_CACHE_DOMAIN: &str = "hpm.dev/v2.1/tier-a-code-cache";
const MAX_TIER_A_CODE_CACHE_ENTRIES: usize = 256;

#[derive(Debug)]
struct CachedTierACode {
    opcodes: [i32; 18],
    code_tokens: Box<[u16; TIER_A_CODE_LEN]>,
}

/// Bounded BLAKE3-keyed cache memoizing Tier-A `target_code` dual-window tokens and 18-opcode
/// histogram counts across repeated wrapper invocations targeting identical bytecode.
#[derive(Debug, Default)]
pub struct TierACodeCache {
    entries: HashMap<B256, CachedTierACode>,
}

impl TierACodeCache {
    /// Creates an empty [`TierACodeCache`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of currently cached bytecode digests.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` iff no bytecode entries are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn get_or_compute(&mut self, target_code: &[u8]) -> &CachedTierACode {
        let mut w = CanonicalWriter::new(TIER_A_CODE_CACHE_DOMAIN);
        w.write_bytes(target_code);
        let key = w.finalize();
        if self.entries.len() >= MAX_TIER_A_CODE_CACHE_ENTRIES && !self.entries.contains_key(&key) {
            self.entries.clear();
        }
        self.entries.entry(key).or_insert_with(|| {
            let mut code_tokens = Box::new([0u16; TIER_A_CODE_LEN]);
            encode_head_tail_into(
                target_code,
                TIER_A_CODE_HEAD,
                TIER_A_CODE_TAIL,
                code_tokens.as_mut_slice(),
            );
            let opcodes = scan_evm_opcodes_18(target_code);
            CachedTierACode {
                opcodes,
                code_tokens,
            }
        })
    }
}

/// Deterministically encodes a heap-boxed [`TierAInferenceRequest`] (`6,272` B archived).
///
/// Uses a bounded [`TierACodeCache`] to skip redundant opcode disassembly and bytecode tokenizing
/// on repeated target contracts.
#[must_use]
pub fn encode_tier_a_request_cached(
    input: &TierAFeatureInput<'_>,
    cache: &mut TierACodeCache,
) -> Box<TierAInferenceRequest> {
    let mut req = TierAInferenceRequest::boxed_empty();
    encode_head_tail_into(
        input.calldata,
        TIER_A_CALLDATA_HEAD,
        TIER_A_CALLDATA_TAIL,
        &mut req.calldata_tokens,
    );
    let cached = cache.get_or_compute(input.target_code);
    req.target_code_tokens
        .copy_from_slice(cached.code_tokens.as_slice());
    fill_tier_a_meta(input, &cached.opcodes, &mut req.tier_a_meta);
    req
}

/// Deterministically encodes a heap-boxed [`TierAInferenceRequest`] (`6,272` B archived) matching
/// `SPEC-14 §4.2` and `integrations/hpm-onnx-sidecar` verbatim.
///
/// Captures both head+tail calldata (`768 + 1 + 255`) AND head+tail target bytecode
/// (`1536 + 1 + 511`) plus 18 bytecode opcode counts so empty-calldata (`0x`) fresh wrapper
/// contracts carrying `DELEGATECALL`/`SELFDESTRUCT`/`CREATE2` are detected before `evm2`!
#[must_use]
pub fn encode_tier_a_request(input: &TierAFeatureInput<'_>) -> Box<TierAInferenceRequest> {
    let mut req = TierAInferenceRequest::boxed_empty();

    encode_head_tail_into(
        input.calldata,
        TIER_A_CALLDATA_HEAD,
        TIER_A_CALLDATA_TAIL,
        &mut req.calldata_tokens,
    );
    encode_head_tail_into(
        input.target_code,
        TIER_A_CODE_HEAD,
        TIER_A_CODE_TAIL,
        &mut req.target_code_tokens,
    );

    let opcodes = scan_evm_opcodes_18(input.target_code);
    fill_tier_a_meta(input, &opcodes, &mut req.tier_a_meta);
    req
}

fn fill_tier_a_meta(input: &TierAFeatureInput<'_>, opcodes: &[i32; 18], meta: &mut [i32; 32]) {
    let (entropy_bps, nonzero_ratio_bps) = calldata_entropy_and_nonzero_bps(input.calldata);
    let age_capped = input
        .target_age_blocks
        .min(WRAPPER_PROMOTION_MAX_AGE_BLOCKS);

    meta[0] = i32::try_from(input.calldata.len()).unwrap_or(i32::MAX);
    meta[1] = nonzero_ratio_bps;
    meta[2] = entropy_bps;
    meta[3] = pack_selector_i32(input.calldata);
    meta[4] = integer_log2_q8_u256(input.tx_value_wei);
    meta[5] = integer_log2_q8_u64(input.gas_limit);
    meta[6] = i32::try_from(input.priority_fee_ratio_bps).unwrap_or(i32::MAX);
    meta[7] = integer_log2_q8_u64(input.sender_nonce);
    meta[8] = i32::try_from(input.target_code.len()).unwrap_or(i32::MAX);
    meta[9] = i32::try_from(age_capped).unwrap_or(50_000);
    meta[10] = i32::from(input.flags.contains(TierAFlags::IS_CREATE_TX));
    meta[11] = i32::from(input.flags.contains(TierAFlags::IS_EIP7702_DELEGATED));
    meta[12] = i32::from(input.flags.contains(TierAFlags::IS_MANIFEST_PINNED_TARGET));
    meta[13] = i32::try_from(input.touches_watched_pool_bitmap).unwrap_or(i32::MAX);

    for (idx, &cnt) in opcodes.iter().enumerate() {
        if let Some(dst) = meta.get_mut(14usize.saturating_add(idx)) {
            *dst = cnt;
        }
    }
}

/// Economic impact metrics derived from Stage-2 counterfactual `evm2` simulation for Tier-B
/// `state_diff_features[18..=25]`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TierBEconomicSignals {
    /// Maximum observed pool reserve drop across watched pools in basis points.
    pub max_watched_pool_reserve_drop_bps: u32,
    /// Observed spot-vs-TWAP divergence in basis points.
    pub spot_twap_divergence_bps: u32,
    /// Signed ERC-4626 share-rate change in basis points (negative = share-price drop).
    pub erc4626_share_rate_delta_bps: i32,
    /// Lending health-factor drop in basis points.
    pub lending_hf_drop_bps: u32,
    /// Estimated net attacker profit ratio in basis points.
    pub net_attacker_profit_ratio_bps: i32,
    /// Watched position NAV loss (`delta_loss / V_pre`) in basis points.
    pub watched_position_delta_loss_bps: u32,
}

/// Complete inputs for deterministic Tier-B deep call-frame & state-diff encoding
/// ([`encode_tier_b_request`]).
#[derive(Clone, Copy, Debug)]
pub struct TierBFeatureInput<'a> {
    /// Recorded internal call/create frames from `HpmInspector`.
    pub call_frames: &'a [CallFrame],
    /// Structural security diff signals extracted from `ReplayTxOutcome`.
    pub structural: &'a StructuralDiffSignals,
    /// Quantitative economic impact metrics from Stage-2 probes.
    pub economic: TierBEconomicSignals,
    /// Active watched protocol/pool/vault/oracle/proxy addresses.
    pub watched_addresses: &'a HashSet<Address>,
    /// Manifest-pinned verified runtime codehashes.
    pub pinned_codehashes: &'a HashSet<B256>,
    /// Recently deployed / unverified contract addresses (`age <= 50_000`).
    pub fresh_contracts: &'a HashSet<Address>,
    /// Known proxy contract addresses.
    pub proxy_addresses: &'a HashSet<Address>,
    /// Whether `HpmInspector` hit its `max_call_frames` budget.
    pub budget_exceeded: bool,
    /// Committed log counts keyed by emitting contract address.
    pub emitted_logs_by_address: &'a HashMap<Address, u32>,
}

/// Deterministically encodes a heap-boxed [`TierBInferenceRequest`] (`18,688` B archived)
/// matching `SPEC-14 §4.2` and `integrations/hpm-onnx-sidecar` verbatim.
///
/// Prioritizes up to `32` internal `CallFrame`s touching watched protocols, unpinned
/// `DELEGATECALL`/`CREATE2`, and deep nested frames so thin-wrapper and middle-padding evasion
/// both expose the true inner exploit frame cleanly!
#[must_use]
pub fn encode_tier_b_request(input: &TierBFeatureInput<'_>) -> Box<TierBInferenceRequest> {
    let mut req = TierBInferenceRequest::boxed_empty();

    let mut target_counts: HashMap<Address, u32> = HashMap::new();
    let mut reverted_child_counts: HashMap<Address, u32> = HashMap::new();
    for frame in input.call_frames {
        let entry = target_counts.entry(frame.target).or_insert(0);
        *entry = entry.saturating_add(1);
        if !frame.succeeded {
            let rev = reverted_child_counts.entry(frame.caller).or_insert(0);
            *rev = rev.saturating_add(1);
        }
    }

    let mut scored: Vec<(u32, usize)> = input
        .call_frames
        .iter()
        .enumerate()
        .map(|(idx, frame)| {
            let score = frame_priority_score(
                frame,
                input.watched_addresses,
                input.pinned_codehashes,
                &target_counts,
            );
            (score, idx)
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    for (slot_idx, &(_, frame_idx)) in scored.iter().take(TIER_B_MAX_FRAMES).enumerate() {
        let Some(frame) = input.call_frames.get(frame_idx) else {
            continue;
        };
        if let Some(tok_dst) = req.frame_calldata_tokens.get_mut(slot_idx) {
            encode_head_tail_into(
                frame.input.as_ref(),
                TIER_B_FRAME_CALLDATA_HEAD,
                TIER_B_FRAME_CALLDATA_TAIL,
                tok_dst,
            );
        }
        if let Some(meta_dst) = req.frame_meta.get_mut(slot_idx) {
            encode_frame_meta_row(
                frame,
                input,
                &target_counts,
                &reverted_child_counts,
                meta_dst,
            );
        }
    }

    encode_state_diff_features(input, &mut req.state_diff_features);
    req
}

fn encode_frame_meta_row(
    frame: &CallFrame,
    input: &TierBFeatureInput<'_>,
    target_counts: &HashMap<Address, u32>,
    reverted_child_counts: &HashMap<Address, u32>,
    meta_dst: &mut [i32; 16],
) {
    let kind_id = match frame.kind {
        CallFrameKind::Call => 0i32,
        CallFrameKind::StaticCall => 1i32,
        CallFrameKind::DelegateCall => 2i32,
        CallFrameKind::CallCode => 3i32,
        CallFrameKind::Create => 4i32,
        CallFrameKind::Create2 => 5i32,
    };
    let gas_ratio_bps = if frame.gas_limit == 0 {
        0
    } else {
        let ratio = u128::from(frame.gas_used)
            .saturating_mul(10_000)
            .checked_div(u128::from(frame.gas_limit))
            .unwrap_or(0)
            .min(10_000);
        i32::try_from(ratio).unwrap_or(10_000)
    };
    let is_reentrant = target_counts.get(&frame.target).copied().unwrap_or(0) >= 2;
    let is_unpinned_delegatecall = matches!(
        frame.kind,
        CallFrameKind::DelegateCall | CallFrameKind::CallCode
    ) && frame.codehash != KECCAK256_EMPTY
        && !frame.codehash.is_zero()
        && !input.pinned_codehashes.contains(&frame.codehash);

    meta_dst[0] = i32::try_from(frame.depth).unwrap_or(i32::MAX);
    meta_dst[1] = kind_id;
    meta_dst[2] = i32::try_from(frame.input.len()).unwrap_or(i32::MAX);
    meta_dst[3] = i32::try_from(frame.output.len()).unwrap_or(i32::MAX);
    meta_dst[4] = integer_log2_q8_u256(frame.value);
    meta_dst[5] = gas_ratio_bps;
    meta_dst[6] = i32::from(frame.succeeded);
    meta_dst[7] = i32::from(frame.committed);
    meta_dst[8] = i32::from(is_reentrant);
    meta_dst[9] = i32::from(is_unpinned_delegatecall);
    meta_dst[10] = i32::from(input.watched_addresses.contains(&frame.target));
    meta_dst[11] = pack_selector_i32(frame.input.as_ref());
    meta_dst[12] = i32::from(input.fresh_contracts.contains(&frame.caller));
    meta_dst[13] = i32::from(input.proxy_addresses.contains(&frame.target));
    meta_dst[14] = i32::try_from(
        input
            .emitted_logs_by_address
            .get(&frame.target)
            .copied()
            .unwrap_or(0),
    )
    .unwrap_or(i32::MAX);
    meta_dst[15] = i32::try_from(
        reverted_child_counts
            .get(&frame.target)
            .copied()
            .unwrap_or(0),
    )
    .unwrap_or(i32::MAX);
}

fn encode_state_diff_features(input: &TierBFeatureInput<'_>, dst: &mut [i32; 64]) {
    let s = input.structural;
    let e = input.economic;
    dst[0] = i32::try_from(s.total_frames).unwrap_or(i32::MAX);
    dst[1] = i32::try_from(s.max_call_depth).unwrap_or(i32::MAX);
    dst[2] = i32::try_from(s.max_reentrancy_cycle_depth).unwrap_or(i32::MAX);
    dst[3] = i32::try_from(s.unique_touched_contracts).unwrap_or(i32::MAX);
    dst[4] = i32::try_from(s.create_count).unwrap_or(i32::MAX);
    dst[5] = i32::try_from(s.create2_count).unwrap_or(i32::MAX);
    dst[6] = i32::try_from(s.selfdestruct_count).unwrap_or(i32::MAX);
    dst[7] = i32::try_from(s.unpinned_delegatecall_count).unwrap_or(i32::MAX);
    dst[8] = i32::try_from(s.safe_module_failures_count).unwrap_or(i32::MAX);
    dst[9] = i32::from(input.budget_exceeded);
    dst[10] = i32::from(s.eip1967_impl_write());
    dst[11] = i32::from(s.eip1967_admin_write());
    dst[12] = i32::from(s.eip1967_beacon_write());
    dst[13] = i32::from(s.diamond_cut_emitted());
    dst[14] = i32::from(s.eip7702_delegation_write());
    dst[15] = i32::try_from(s.unlimited_erc20_approval_count).unwrap_or(i32::MAX);
    dst[16] = i32::try_from(s.set_approval_for_all_true_count).unwrap_or(i32::MAX);
    dst[17] = i32::from(s.paused_event_emitted());
    dst[18] = i32::try_from(e.max_watched_pool_reserve_drop_bps).unwrap_or(i32::MAX);
    dst[19] = i32::try_from(e.spot_twap_divergence_bps).unwrap_or(i32::MAX);
    dst[20] = e.erc4626_share_rate_delta_bps;
    dst[21] = i32::try_from(e.lending_hf_drop_bps).unwrap_or(i32::MAX);
    dst[22] = i32::from(s.same_tx_flashloan_cycle());
    dst[23] = i32::from(s.multi_pool_cyclic_swap());
    dst[24] = e.net_attacker_profit_ratio_bps;
    dst[25] = i32::try_from(e.watched_position_delta_loss_bps).unwrap_or(i32::MAX);
}

fn frame_priority_score(
    frame: &CallFrame,
    watched_addresses: &HashSet<Address>,
    pinned_codehashes: &HashSet<B256>,
    target_counts: &HashMap<Address, u32>,
) -> u32 {
    let mut score: u32 = 0;
    if watched_addresses.contains(&frame.target) {
        score = score.saturating_add(1_000);
    }
    let is_unpinned_delegate = matches!(
        frame.kind,
        CallFrameKind::DelegateCall | CallFrameKind::CallCode
    ) && !pinned_codehashes.contains(&frame.codehash);
    if is_unpinned_delegate {
        score = score.saturating_add(500);
    }
    if matches!(frame.kind, CallFrameKind::Create | CallFrameKind::Create2) {
        score = score.saturating_add(300);
    }
    if target_counts.get(&frame.target).copied().unwrap_or(0) >= 2 {
        score = score.saturating_add(250);
    }
    if !frame.input.is_empty() {
        score = score.saturating_add(100);
    }
    if !frame.value.is_zero() {
        score = score.saturating_add(50);
    }
    score.saturating_add(frame.depth.min(64))
}

/// Configuration for [`OnnxSidecarClient`] over `/run/hpm/onnx-sidecar.sock`.
#[derive(Clone, Debug)]
pub struct OnnxClientConfig {
    /// Unix domain socket path for `integrations/hpm-onnx-sidecar`.
    pub socket_path: PathBuf,
    /// Hard wall-clock timeout for Tier-A pre-execution inference (default `1.0 ms`).
    pub tier_a_timeout: Duration,
    /// Hard wall-clock timeout for Tier-B post-`evm2` inference (default `3.0 ms`).
    pub tier_b_timeout: Duration,
    /// Hard wall-clock timeout for sidecar health/manifest probes (default `50 ms`).
    pub health_timeout: Duration,
    /// Optional `SO_PEERCRED` peer UID allowlist verified on every connected UDS stream.
    pub allowed_peer_uids: Option<PeerUidAllowlist>,
    /// Optional expected SHA-256 digest of the Tier-A `.onnx` model (`E9121` on mismatch).
    pub expected_tier_a_sha256: Option<[u8; 32]>,
    /// Optional expected SHA-256 digest of the Tier-B `.onnx` model (`E9121` on mismatch).
    pub expected_tier_b_sha256: Option<[u8; 32]>,
}

impl Default for OnnxClientConfig {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from(DEFAULT_ONNX_SOCKET_PATH),
            tier_a_timeout: DEFAULT_TIER_A_TIMEOUT,
            tier_b_timeout: DEFAULT_TIER_B_TIMEOUT,
            health_timeout: DEFAULT_ONNX_HEALTH_TIMEOUT,
            allowed_peer_uids: None,
            expected_tier_a_sha256: None,
            expected_tier_b_sha256: None,
        }
    }
}

/// Non-blocking outcome of a single ONNX sidecar inference call.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-outcome fail-safe ONNX call result (Verdict vs Degraded W9151)"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OnnxCallOutcome {
    /// Validated (`sum == 10_000`) ONNX sidecar verdict.
    Verdict(OnnxVerdict),
    /// Sidecar timed out, refused connection, or closed pipe; degraded cleanly via `W9151`.
    Degraded(SentinelWarning),
}

struct PooledOnnxConn {
    stream: UnixStream,
    read_buf: HpmxAlignedBuf,
}

impl std::fmt::Debug for PooledOnnxConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PooledOnnxConn")
            .field("read_buf_cap", &self.read_buf.capacity())
            .finish_non_exhaustive()
    }
}

/// Safe-Rust fail-safe UDS client streaming `HPMX` Tier-A / Tier-B / Health requests to
/// `integrations/hpm-onnx-sidecar` (`SPEC-14 §4.1`).
///
/// Maintains a persistent `SO_PEERCRED`-verified [`UnixStream`] + reusable 16-byte-aligned read
/// buffer with transparent single-retry reconnect when a peer closes an idle socket.
#[derive(Clone, Debug)]
pub struct OnnxSidecarClient {
    config: OnnxClientConfig,
    pool: Arc<tokio::sync::Mutex<Option<PooledOnnxConn>>>,
}

impl OnnxSidecarClient {
    /// Creates an [`OnnxSidecarClient`] with `config`.
    #[must_use]
    pub fn new(config: OnnxClientConfig) -> Self {
        Self {
            config,
            pool: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }

    /// Returns a reference to the client's [`OnnxClientConfig`].
    #[must_use]
    pub const fn config(&self) -> &OnnxClientConfig {
        &self.config
    }

    /// Executes a Tier-A pre-execution inference call with hard `tier_a_timeout` (`1.0 ms` default).
    ///
    /// Validates token vocabulary (`0..=257`) before transmitting. Timeouts and transport
    /// disconnects degrade cleanly to `Ok(OnnxCallOutcome::Degraded(W9151))`.
    /// Malformed verdicts (`sum != 10_000` -> `E9122`), manifest digest mismatches (`E9121`), or
    /// protocol errors (`E9120`) fail closed as `Err(SentinelError)`.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::OnnxInvalidVerdict`] (`E9122`),
    /// [`SentinelError::OnnxManifestMismatch`] (`E9121`), or
    /// [`SentinelError::OnnxSidecarProtocol`] (`E9120`).
    pub async fn infer_tier_a(
        &self,
        request: &TierAInferenceRequest,
    ) -> Result<OnnxCallOutcome, SentinelError> {
        request.validate_vocab()?;
        self.infer_tier_a_encoded(request).await
    }

    /// Fast path for internally encoded [`TierAInferenceRequest`]s produced by
    /// [`encode_tier_a_request`] or [`encode_tier_a_request_cached`] (where vocabulary `0..=257`
    /// is upheld by construction), skipping redundant token validation scans.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::OnnxInvalidVerdict`] (`E9122`),
    /// [`SentinelError::OnnxManifestMismatch`] (`E9121`), or
    /// [`SentinelError::OnnxSidecarProtocol`] (`E9120`).
    pub async fn infer_tier_a_encoded(
        &self,
        request: &TierAInferenceRequest,
    ) -> Result<OnnxCallOutcome, SentinelError> {
        let payload = request.to_rkyv_bytes()?;
        self.infer_raw_verdict(
            OnnxTierLabel::TierA,
            ONNX_LANE_TIER_A,
            payload.as_slice(),
            self.config.tier_a_timeout,
            self.config.expected_tier_a_sha256,
        )
        .await
    }

    /// Executes a Tier-B post-`evm2` inference call with hard `tier_b_timeout` (`3.0 ms` default).
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::OnnxInvalidVerdict`] (`E9122`),
    /// [`SentinelError::OnnxManifestMismatch`] (`E9121`), or
    /// [`SentinelError::OnnxSidecarProtocol`] (`E9120`).
    pub async fn infer_tier_b(
        &self,
        request: &TierBInferenceRequest,
    ) -> Result<OnnxCallOutcome, SentinelError> {
        request.validate_vocab()?;
        self.infer_tier_b_encoded(request).await
    }

    /// Fast path for internally encoded [`TierBInferenceRequest`]s produced by
    /// [`encode_tier_b_request`], skipping redundant token validation scans.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::OnnxInvalidVerdict`] (`E9122`),
    /// [`SentinelError::OnnxManifestMismatch`] (`E9121`), or
    /// [`SentinelError::OnnxSidecarProtocol`] (`E9120`).
    pub async fn infer_tier_b_encoded(
        &self,
        request: &TierBInferenceRequest,
    ) -> Result<OnnxCallOutcome, SentinelError> {
        let payload = request.to_rkyv_bytes()?;
        self.infer_raw_verdict(
            OnnxTierLabel::TierB,
            ONNX_LANE_TIER_B,
            payload.as_slice(),
            self.config.tier_b_timeout,
            self.config.expected_tier_b_sha256,
        )
        .await
    }

    async fn connect_verified_stream(&self) -> Result<UnixStream, ExExCoreError> {
        let stream = UnixStream::connect(&self.config.socket_path).await?;
        if let Some(allowlist) = &self.config.allowed_peer_uids {
            verify_peer_cred(&stream, allowlist)?;
        }
        Ok(stream)
    }

    async fn exchange_once(
        conn: &mut PooledOnnxConn,
        lane_id: u8,
        payload: &[u8],
    ) -> Result<HpmxHeader, ExExCoreError> {
        write_hpmx_frame_vectored(
            &mut conn.stream,
            lane_id,
            HPMX_FLAG_REQUEST,
            payload,
            MAX_ONNX_FRAME_BYTES,
        )
        .await?;
        read_hpmx_frame_into(&mut conn.stream, &mut conn.read_buf, MAX_ONNX_FRAME_BYTES).await
    }

    async fn exchange_pooled(
        &self,
        lane_id: u8,
        payload: &[u8],
    ) -> Result<(PooledOnnxConn, HpmxHeader), ExExCoreError> {
        let mut pooled = self.pool.lock().await.take();
        if let Some(mut existing) = pooled.take() {
            match Self::exchange_once(&mut existing, lane_id, payload).await {
                Ok(hdr) => Ok((existing, hdr)),
                Err(err) if is_retryable_stale_onnx_conn(&err) => {
                    let stream = self.connect_verified_stream().await?;
                    let mut fresh = PooledOnnxConn {
                        stream,
                        read_buf: existing.read_buf,
                    };
                    let hdr = Self::exchange_once(&mut fresh, lane_id, payload).await?;
                    Ok((fresh, hdr))
                }
                Err(err) => Err(err),
            }
        } else {
            let stream = self.connect_verified_stream().await?;
            let mut fresh = PooledOnnxConn {
                stream,
                read_buf: HpmxAlignedBuf::with_capacity(256),
            };
            let hdr = Self::exchange_once(&mut fresh, lane_id, payload).await?;
            Ok((fresh, hdr))
        }
    }

    /// Queries sidecar health and pinned Tier-A/Tier-B SHA-256 digests (`ONNX_LANE_HEALTH`).
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::OnnxManifestMismatch`] (`E9121`),
    /// [`SentinelError::OnnxSidecarProtocol`] (`E9120`), or [`SentinelError::Io`].
    pub async fn health_check(&self, nonce: u64) -> Result<SidecarHealthResponse, SentinelError> {
        let req = SidecarHealthRequest { nonce };
        let payload = rkyv_to_aligned_bytes(&req)?;
        let fut = async {
            let (mut conn, header) = self
                .exchange_pooled(ONNX_LANE_HEALTH, payload.as_slice())
                .await
                .map_err(map_core_onnx_error)?;
            if (header.flags & HPMX_FLAG_ERROR) != 0 {
                let err_resp = decode_sidecar_error_response(&conn.read_buf)?;
                return Err(map_core_onnx_error(err_resp.into_error()));
            }
            if header.lane_id != ONNX_LANE_HEALTH {
                return Err(SentinelError::OnnxSidecarProtocol(format!(
                    "expected health lane {ONNX_LANE_HEALTH}, got {}",
                    header.lane_id
                )));
            }
            let resp = decode_sidecar_health_response(&conn.read_buf)?;
            conn.read_buf.clear();
            *self.pool.lock().await = Some(conn);
            if resp.nonce != nonce {
                return Err(SentinelError::OnnxSidecarProtocol(format!(
                    "sidecar health nonce mismatch: expected {nonce}, got {}",
                    resp.nonce
                )));
            }
            if let Some(expected_a) = self.config.expected_tier_a_sha256
                && resp.tier_a_model_sha256 != expected_a
            {
                return Err(SentinelError::OnnxManifestMismatch(
                    "sidecar Tier-A model SHA-256 mismatch".to_owned(),
                ));
            }
            if let Some(expected_b) = self.config.expected_tier_b_sha256
                && resp.tier_b_model_sha256 != expected_b
            {
                return Err(SentinelError::OnnxManifestMismatch(
                    "sidecar Tier-B model SHA-256 mismatch".to_owned(),
                ));
            }
            Ok(resp)
        };

        tokio::time::timeout(self.config.health_timeout, fut)
            .await
            .map_err(|_| {
                SentinelError::OnnxSidecarProtocol("ONNX sidecar health probe timed out".to_owned())
            })?
    }

    async fn infer_raw_verdict(
        &self,
        tier: OnnxTierLabel,
        lane_id: u8,
        payload: &[u8],
        deadline: Duration,
        expected_sha256: Option<[u8; 32]>,
    ) -> Result<OnnxCallOutcome, SentinelError> {
        let (mut conn, header) =
            match tokio::time::timeout(deadline, self.exchange_pooled(lane_id, payload)).await {
                Err(_) => {
                    return Ok(OnnxCallOutcome::Degraded(
                        SentinelWarning::OnnxSidecarDegraded {
                            tier,
                            reason: format!(
                                "inference exceeded hard {} us deadline",
                                deadline.as_micros()
                            ),
                        },
                    ));
                }
                Ok(Err(ExExCoreError::Io(err))) => {
                    return Ok(OnnxCallOutcome::Degraded(
                        SentinelWarning::OnnxSidecarDegraded {
                            tier,
                            reason: format!("sidecar UDS transport unavailable: {err}"),
                        },
                    ));
                }
                Ok(Err(ExExCoreError::PeerClosed)) => {
                    return Ok(OnnxCallOutcome::Degraded(
                        SentinelWarning::OnnxSidecarDegraded {
                            tier,
                            reason: "sidecar closed connection before returning verdict".to_owned(),
                        },
                    ));
                }
                Ok(Err(other)) => return Err(map_core_onnx_error(other)),
                Ok(Ok(pair)) => pair,
            };

        if (header.flags & HPMX_FLAG_ERROR) != 0 {
            let err_resp = decode_sidecar_error_response(&conn.read_buf)?;
            return Err(map_core_onnx_error(err_resp.into_error()));
        }
        if header.lane_id != lane_id {
            return Err(SentinelError::OnnxSidecarProtocol(format!(
                "sidecar response lane {} != requested lane {lane_id}",
                header.lane_id
            )));
        }

        let verdict = decode_onnx_verdict(&conn.read_buf).map_err(map_core_onnx_error)?;
        conn.read_buf.clear();
        *self.pool.lock().await = Some(conn);

        if let Some(expected) = expected_sha256
            && verdict.model_sha256 != expected
        {
            return Err(SentinelError::OnnxManifestMismatch(format!(
                "ONNX {} verdict model_sha256 mismatch",
                tier.as_str()
            )));
        }

        Ok(OnnxCallOutcome::Verdict(verdict))
    }
}

fn is_retryable_stale_onnx_conn(err: &ExExCoreError) -> bool {
    match err {
        ExExCoreError::PeerClosed => true,
        ExExCoreError::Io(io_err) => matches!(
            io_err.kind(),
            ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::UnexpectedEof
        ),
        _ => false,
    }
}

fn map_core_onnx_error(err: ExExCoreError) -> SentinelError {
    match err {
        ExExCoreError::OnnxProtocol(msg) => SentinelError::OnnxSidecarProtocol(msg),
        ExExCoreError::OnnxManifestMismatch(msg) => SentinelError::OnnxManifestMismatch(msg),
        ExExCoreError::OnnxInvalidVerdict(msg) => SentinelError::OnnxInvalidVerdict(msg),
        ExExCoreError::PeerUnauthorized { peer_uid, peer_gid } => {
            SentinelError::OnnxSidecarProtocol(format!(
                "unauthorized ONNX sidecar peer uid={peer_uid} gid={peer_gid}"
            ))
        }
        other => SentinelError::Core(other),
    }
}

/// Closed zero-`dyn` ONNX inference backend embedded inside [`crate::engine::SentinelEngine`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed static enum ONNX inference backend ontology (Disabled vs UdsSidecar)"
)]
#[derive(Clone, Debug, Default)]
pub enum OnnxInferenceBackend {
    /// Deterministic-only mode: ONNX sidecar is never contacted.
    #[default]
    Disabled,
    /// Live safe-Rust `HPMX` UDS client targeting `integrations/hpm-onnx-sidecar`.
    UdsSidecar(Box<OnnxSidecarClient>),
}

/// Bounded `INV-SENT-07` policy effect computed from an [`OnnxVerdict`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnnxPolicyEffect {
    /// Final `p_material_bps` passed into `hpm-kernel::protection_math` (strictly unchanged in
    /// `Disabled`/`Shadow`/`AdvisoryClamp` or on high uncertainty; strictly clamped to
    /// `[p_material_floor_bps, p_material_ceil_bps]` in `PolicyGated`).
    pub effective_p_material_bps: u16,
    /// `true` iff `malicious_prob_bps >= cfg.tier_b_alert_bps`.
    pub alert_triggered: bool,
    /// `true` iff high uncertainty (`W9155`) forced the ML path to `AlertOnly`.
    pub forced_alert_only: bool,
    /// Optional non-blocking warning (`W9150` in `Shadow`, `W9155` on high uncertainty).
    pub warning: Option<SentinelWarning>,
}

/// Applies `INV-SENT-07` policy gating and probability clamping to a validated [`OnnxVerdict`].
///
/// Guarantees:
/// - `Disabled`: ignores verdict and returns `base_p_material_bps` untouched.
/// - `Shadow`: returns `base_p_material_bps` untouched and emits `W9150` shadow alert telemetry
///   when `malicious_prob_bps >= tier_b_alert_bps`.
/// - `AdvisoryClamp`: computes alerts without modifying `base_p_material_bps` (ML NEVER elevates
///   automated exits).
/// - `PolicyGated`:
///   - If `verdict.uncertainty_bps > cfg.max_uncertainty_bps`: returns `base_p_material_bps`
///     untouched, sets `forced_alert_only = true`, and emits `W9155` (`HighUncertaintyAlertOnly`).
///   - Otherwise clamps `verdict.malicious_prob_bps()` strictly inside
///     `[cfg.p_material_floor_bps, cfg.p_material_ceil_bps]`.
///
/// # Errors
///
/// Returns [`SentinelError::OnnxInvalidVerdict`] (`E9122`) if `verdict.validate_sum_10000()` fails.
pub fn apply_onnx_verdict_policy(
    cfg: &OnnxAssistConfig,
    verdict: &OnnxVerdict,
    base_p_material_bps: u16,
    policy_label: &str,
    position_key: B256,
) -> Result<OnnxPolicyEffect, SentinelError> {
    verdict.validate_sum_10000().map_err(map_core_onnx_error)?;
    let malicious_bps = verdict.malicious_prob_bps();
    let alert_triggered = malicious_bps >= cfg.tier_b_alert_bps;

    match cfg.mode {
        OnnxAssistMode::Disabled => Ok(OnnxPolicyEffect {
            effective_p_material_bps: base_p_material_bps,
            alert_triggered: false,
            forced_alert_only: false,
            warning: None,
        }),
        OnnxAssistMode::Shadow => {
            let (top_class, top_prob) = verdict.top_class();
            let warning = if alert_triggered {
                Some(SentinelWarning::ShadowModeAlert {
                    policy_label: policy_label.to_owned(),
                    position_key,
                    summary: format!(
                        "ONNX shadow verdict class={} prob={}bps malicious={}bps uncertainty={}bps",
                        top_class.label(),
                        top_prob,
                        malicious_bps,
                        verdict.uncertainty_bps
                    ),
                })
            } else {
                None
            };
            Ok(OnnxPolicyEffect {
                effective_p_material_bps: base_p_material_bps,
                alert_triggered,
                forced_alert_only: false,
                warning,
            })
        }
        OnnxAssistMode::AdvisoryClamp => {
            let warning = if verdict.uncertainty_bps > cfg.max_uncertainty_bps {
                Some(SentinelWarning::HighUncertaintyAlertOnly {
                    uncertainty_bps: verdict.uncertainty_bps,
                    max_uncertainty_bps: cfg.max_uncertainty_bps,
                })
            } else {
                None
            };
            Ok(OnnxPolicyEffect {
                effective_p_material_bps: base_p_material_bps,
                alert_triggered,
                forced_alert_only: verdict.uncertainty_bps > cfg.max_uncertainty_bps,
                warning,
            })
        }
        OnnxAssistMode::PolicyGated => {
            if verdict.uncertainty_bps > cfg.max_uncertainty_bps {
                return Ok(OnnxPolicyEffect {
                    effective_p_material_bps: base_p_material_bps,
                    alert_triggered,
                    forced_alert_only: true,
                    warning: Some(SentinelWarning::HighUncertaintyAlertOnly {
                        uncertainty_bps: verdict.uncertainty_bps,
                        max_uncertainty_bps: cfg.max_uncertainty_bps,
                    }),
                });
            }
            let clamped = malicious_bps.clamp(cfg.p_material_floor_bps, cfg.p_material_ceil_bps);
            Ok(OnnxPolicyEffect {
                effective_p_material_bps: clamped,
                alert_triggered,
                forced_alert_only: false,
                warning: None,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Bytes, address};
    use hpm_domain::DiagCode;
    use hpm_exex_core::{
        BYTE_VOCAB_PAD, BYTE_VOCAB_TRUNC_SEP, HPMX_FLAG_RESPONSE, SecureUdsListener,
        TIER_A_CALLDATA_LEN, TIER_A_CODE_LEN, read_hpmx_frame, write_hpmx_rkyv,
    };

    use super::*;

    #[test]
    fn tier_a_encodes_empty_calldata_fresh_wrapper_bytecode_and_opcodes() {
        // Fresh wrapper contract invoked with empty calldata (`0x`), containing PUSH1 0x00,
        // DELEGATECALL (0xf4), CREATE2 (0xf5), SELFDESTRUCT (0xff), and PUSH2 0xffff (whose
        // immediate bytes must NOT be miscounted as SELFDESTRUCT!).
        let wrapper_code = [
            0x60, 0x00, // PUSH1 0x00
            0xf4, // DELEGATECALL
            0xf5, // CREATE2
            0x61, 0xff, 0xff, // PUSH2 0xffff (immediates must be skipped!)
            0xff, // SELFDESTRUCT
        ];
        let req = encode_tier_a_request(&TierAFeatureInput {
            calldata: &[],
            target_code: &wrapper_code,
            tx_value_wei: U256::ZERO,
            gas_limit: 500_000,
            priority_fee_ratio_bps: 12_000,
            sender_nonce: 0,
            target_age_blocks: 0,
            flags: TierAFlags::from_bits(0),
            touches_watched_pool_bitmap: 0,
        });

        req.validate_vocab().expect("all tokens in 0..258");
        assert!(req.calldata_tokens.iter().all(|&t| t == BYTE_VOCAB_PAD));
        assert_eq!(req.calldata_tokens.len(), TIER_A_CALLDATA_LEN);
        assert_eq!(req.target_code_tokens.len(), TIER_A_CODE_LEN);
        assert_eq!(req.target_code_tokens[0], 0x60);
        assert_eq!(req.target_code_tokens[2], 0xf4);
        assert_eq!(req.tier_a_meta[0], 0); // calldata_len == 0
        assert_eq!(req.tier_a_meta[8], 8); // target_code_len == 8
        assert_eq!(req.tier_a_meta[9], 0); // fresh age == 0
        assert_eq!(req.tier_a_meta[14], 1); // DELEGATECALL count
        assert_eq!(req.tier_a_meta[19], 1); // CREATE2 count
        assert_eq!(req.tier_a_meta[20], 1); // SELFDESTRUCT count (NOT 3!)
    }

    #[test]
    fn tier_b_encodes_depth3_internal_frame_with_head_tail_anti_middle_padding() {
        let watched_pool = address!("0x1111111111111111111111111111111111111111");
        let wrapper = address!("0x2222222222222222222222222222222222222222");

        // Build an oversized 600-byte depth-3 payload with recognizable head selector and tail marker.
        let mut deep_payload = vec![0x00u8; 600];
        if let Some(head) = deep_payload.get_mut(0..4) {
            head.copy_from_slice(&[0x36, 0x59, 0xcf, 0xe6]); // upgradeTo selector
        }
        if let Some(tail) = deep_payload.get_mut(599) {
            *tail = 0xee;
        }

        let frames = vec![
            CallFrame {
                depth: 0,
                kind: CallFrameKind::Call,
                caller: address!("0x9999999999999999999999999999999999999999"),
                target: wrapper,
                bytecode_address: wrapper,
                codehash: B256::repeat_byte(0x01),
                value: U256::ZERO,
                gas_limit: 500_000,
                gas_used: 400_000,
                input: Bytes::new(), // empty outer calldata!
                output: Bytes::new(),
                succeeded: true,
                committed: true,
            },
            CallFrame {
                depth: 3,
                kind: CallFrameKind::DelegateCall,
                caller: wrapper,
                target: watched_pool,
                bytecode_address: address!("0x3333333333333333333333333333333333333333"),
                codehash: B256::repeat_byte(0x99),
                value: U256::ZERO,
                gas_limit: 200_000,
                gas_used: 150_000,
                input: Bytes::from(deep_payload),
                output: Bytes::new(),
                succeeded: true,
                committed: true,
            },
        ];

        let mut watched = HashSet::new();
        watched.insert(watched_pool);
        let structural = StructuralDiffSignals {
            total_frames: 2,
            max_call_depth: 3,
            unpinned_delegatecall_count: 1,
            flags: crate::simulator::StructuralSignalFlags::from_bits(
                crate::simulator::StructuralSignalFlags::EIP1967_IMPL_WRITE,
            ),
            ..StructuralDiffSignals::default()
        };

        let req = encode_tier_b_request(&TierBFeatureInput {
            call_frames: &frames,
            structural: &structural,
            economic: TierBEconomicSignals {
                watched_position_delta_loss_bps: 4_000,
                ..TierBEconomicSignals::default()
            },
            watched_addresses: &watched,
            pinned_codehashes: &HashSet::new(),
            fresh_contracts: &HashSet::new(),
            proxy_addresses: &watched,
            budget_exceeded: false,
            emitted_logs_by_address: &HashMap::new(),
        });

        req.validate_vocab().expect("valid Tier B tokens");
        // Watched depth-3 DELEGATECALL frame must be prioritized into slot 0!
        assert_eq!(req.frame_meta[0][0], 3); // depth 3
        assert_eq!(req.frame_meta[0][1], 2); // DelegateCall
        assert_eq!(req.frame_meta[0][9], 1); // unpinned delegatecall
        assert_eq!(req.frame_meta[0][10], 1); // watched protocol
        assert_eq!(
            req.frame_meta[0][11],
            i32::from_be_bytes([0x36, 0x59, 0xcf, 0xe6])
        );
        // Verify head + TRUNC_SEP + tail preserved both selector and tail byte 0xee!
        assert_eq!(req.frame_calldata_tokens[0][0], 0x36);
        assert_eq!(
            req.frame_calldata_tokens[0][TIER_B_FRAME_CALLDATA_HEAD],
            BYTE_VOCAB_TRUNC_SEP
        );
        assert_eq!(req.frame_calldata_tokens[0][255], 0xee);
        assert_eq!(req.state_diff_features[10], 1); // eip1967_impl_write
        assert_eq!(req.state_diff_features[25], 4_000); // watched_position_delta_loss_bps
    }

    #[test]
    fn inv_sent_07_clamps_policy_gated_and_enforces_shadow_and_uncertainty_rules() {
        let pos = B256::repeat_byte(0x77);
        let malicious = OnnxVerdict {
            class_probs_bps: [200, 9_800, 0, 0, 0, 0, 0, 0], // 9_800 malicious > 9_500 ceil
            uncertainty_bps: 400,
            top_frame_indices: [0; 4],
            model_sha256: [0x11; 32],
            inference_us: 150,
        };

        // PolicyGated clamps strictly into [2_500, 9_500]
        let cfg_gated = OnnxAssistConfig {
            mode: OnnxAssistMode::PolicyGated,
            ..OnnxAssistConfig::default()
        };
        let eff = apply_onnx_verdict_policy(&cfg_gated, &malicious, 5_000, "p", pos)
            .expect("valid verdict");
        assert_eq!(eff.effective_p_material_bps, 9_500);
        assert!(!eff.forced_alert_only);

        // Low malicious probability clamps strictly to floor 2_500
        let benign = OnnxVerdict {
            class_probs_bps: [9_900, 100, 0, 0, 0, 0, 0, 0],
            uncertainty_bps: 100,
            top_frame_indices: [0; 4],
            model_sha256: [0x11; 32],
            inference_us: 150,
        };
        let eff_floor =
            apply_onnx_verdict_policy(&cfg_gated, &benign, 5_000, "p", pos).expect("valid");
        assert_eq!(eff_floor.effective_p_material_bps, 2_500);

        // High uncertainty forces AlertOnly + W9155 and preserves base_p_material_bps
        let uncertain = OnnxVerdict {
            class_probs_bps: [1_000, 9_000, 0, 0, 0, 0, 0, 0],
            uncertainty_bps: 3_500, // > 2_500 max
            top_frame_indices: [0; 4],
            model_sha256: [0x11; 32],
            inference_us: 150,
        };
        let eff_unc =
            apply_onnx_verdict_policy(&cfg_gated, &uncertain, 5_000, "p", pos).expect("valid");
        assert_eq!(eff_unc.effective_p_material_bps, 5_000);
        assert!(eff_unc.forced_alert_only);
        assert_eq!(eff_unc.warning.expect("W9155").diag_code(), DiagCode::W9155);

        // Shadow mode emits W9150 without changing base_p_material_bps
        let cfg_shadow = OnnxAssistConfig {
            mode: OnnxAssistMode::Shadow,
            ..OnnxAssistConfig::default()
        };
        let eff_shadow = apply_onnx_verdict_policy(&cfg_shadow, &malicious, 5_000, "p", pos)
            .expect("valid shadow");
        assert_eq!(eff_shadow.effective_p_material_bps, 5_000);
        assert_eq!(
            eff_shadow.warning.expect("W9150").diag_code(),
            DiagCode::W9150
        );

        // Bad sum rejects with E9122
        let bad_sum = OnnxVerdict {
            class_probs_bps: [5_000, 4_000, 0, 0, 0, 0, 0, 0],
            uncertainty_bps: 100,
            top_frame_indices: [0; 4],
            model_sha256: [0x11; 32],
            inference_us: 150,
        };
        assert_eq!(
            apply_onnx_verdict_policy(&cfg_gated, &bad_sum, 5_000, "p", pos)
                .expect_err("bad sum")
                .diag_code(),
            DiagCode::E9122
        );
    }

    #[tokio::test]
    async fn uds_onnx_client_degrades_on_timeout_w9151_and_rejects_bad_sum_e9122() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("onnx-sidecar.sock");
        let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid");
        let listener =
            SecureUdsListener::bind(&sock_path, allowlist.clone()).expect("bind mock onnx uds");

        // Spawn mock sidecar handling 3 connections:
        // 1) valid verdict, 2) slow timeout (> 5ms), 3) invalid sum != 10_000.
        let server = tokio::spawn(async move {
            // Connection 1: valid Tier A verdict
            let (mut s1, _) = listener.accept_verified().await.expect("accept 1");
            let frame1 = read_hpmx_frame(&mut s1, MAX_ONNX_FRAME_BYTES)
                .await
                .expect("read req 1");
            assert_eq!(frame1.header.lane_id, ONNX_LANE_TIER_A);
            let ok_verdict = OnnxVerdict {
                class_probs_bps: [1_500, 8_500, 0, 0, 0, 0, 0, 0],
                uncertainty_bps: 300,
                top_frame_indices: [0; 4],
                model_sha256: [0x42; 32],
                inference_us: 95,
            };
            write_hpmx_rkyv(
                &mut s1,
                ONNX_LANE_TIER_A,
                HPMX_FLAG_RESPONSE,
                &ok_verdict,
                MAX_ONNX_FRAME_BYTES,
            )
            .await
            .expect("write ok verdict");
            drop(s1);

            // Connection 2: stall past client deadline to trigger W9151 fail-safe degradation
            // (handled in a spawned task so the mock server immediately accepts connection 3).
            let (mut s2, _) = listener.accept_verified().await.expect("accept 2");
            let slow_task = tokio::spawn(async move {
                let _ = read_hpmx_frame(&mut s2, MAX_ONNX_FRAME_BYTES).await;
                tokio::time::sleep(Duration::from_millis(60)).await;
            });

            // Connection 3: corrupt sum != 10_000 -> E9122
            let (mut s3, _) = listener.accept_verified().await.expect("accept 3");
            let _ = read_hpmx_frame(&mut s3, MAX_ONNX_FRAME_BYTES)
                .await
                .expect("read req 3");
            let bad_verdict = OnnxVerdict {
                class_probs_bps: [1_000, 1_000, 0, 0, 0, 0, 0, 0],
                uncertainty_bps: 100,
                top_frame_indices: [0; 4],
                model_sha256: [0x42; 32],
                inference_us: 50,
            };
            write_hpmx_rkyv(
                &mut s3,
                ONNX_LANE_TIER_A,
                HPMX_FLAG_RESPONSE,
                &bad_verdict,
                MAX_ONNX_FRAME_BYTES,
            )
            .await
            .expect("write bad verdict");
            let _ = slow_task.await;
        });

        let client = OnnxSidecarClient::new(OnnxClientConfig {
            socket_path: sock_path,
            tier_a_timeout: Duration::from_millis(15),
            tier_b_timeout: Duration::from_millis(15),
            health_timeout: Duration::from_millis(50),
            allowed_peer_uids: Some(allowlist),
            expected_tier_a_sha256: Some([0x42; 32]),
            expected_tier_b_sha256: None,
        });

        let req = TierAInferenceRequest::boxed_empty();

        // 1) Valid verdict
        let out1 = client.infer_tier_a(&req).await.expect("call 1 ok");
        assert!(matches!(
            out1,
            OnnxCallOutcome::Verdict(v) if v.malicious_prob_bps() == 8_500
        ));

        // 2) Timeout degrades gracefully via W9151 (never fails!)
        let out2 = client.infer_tier_a(&req).await.expect("call 2 degrades");
        assert!(matches!(
            out2,
            OnnxCallOutcome::Degraded(w) if w.diag_code() == DiagCode::W9151
        ));

        // 3) Bad sum fails closed with E9122
        let err3 = client.infer_tier_a(&req).await.expect_err("call 3 bad sum");
        assert_eq!(err3.diag_code(), DiagCode::E9122);

        server.await.expect("mock server clean exit");
    }

    #[tokio::test]
    async fn uds_onnx_client_reuses_persistent_connection_across_multiple_calls() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("onnx-persistent.sock");
        let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid");
        let listener =
            SecureUdsListener::bind(&sock_path, allowlist.clone()).expect("bind persistent mock");

        let server = tokio::spawn(async move {
            // Accept EXACTLY ONE connection and serve 4 sequential frames on it.
            let (mut stream, _) = listener.accept_verified().await.expect("accept single");
            for idx in 0u32..4 {
                let frame = read_hpmx_frame(&mut stream, MAX_ONNX_FRAME_BYTES)
                    .await
                    .expect("read frame");
                assert_eq!(frame.header.lane_id, ONNX_LANE_TIER_A);
                let verdict = OnnxVerdict {
                    class_probs_bps: [2_000, 8_000, 0, 0, 0, 0, 0, 0],
                    uncertainty_bps: 100,
                    top_frame_indices: [0; 4],
                    model_sha256: [0x77; 32],
                    inference_us: 40u32.saturating_add(idx),
                };
                write_hpmx_rkyv(
                    &mut stream,
                    ONNX_LANE_TIER_A,
                    HPMX_FLAG_RESPONSE,
                    &verdict,
                    MAX_ONNX_FRAME_BYTES,
                )
                .await
                .expect("write verdict");
            }
        });

        let client = OnnxSidecarClient::new(OnnxClientConfig {
            socket_path: sock_path,
            tier_a_timeout: Duration::from_millis(100),
            tier_b_timeout: Duration::from_millis(100),
            health_timeout: Duration::from_millis(100),
            allowed_peer_uids: Some(allowlist),
            expected_tier_a_sha256: Some([0x77; 32]),
            expected_tier_b_sha256: None,
        });
        let req = TierAInferenceRequest::boxed_empty();
        for idx in 0u32..4 {
            let out = client.infer_tier_a_encoded(&req).await.expect("call ok");
            assert!(matches!(
                out,
                OnnxCallOutcome::Verdict(v) if v.inference_us == 40u32.saturating_add(idx)
            ));
        }
        server.await.expect("persistent server clean exit");
    }
}
