//! `ExecutionId`-gated, journal-before-broadcast transaction broadcaster (`SPEC-02`, `FC-01`,
//! `FC-07`, `OFFCHAIN_EVM_DEVSECOPS`).
//!
//! Routes 100% of `eth_sendRawTransaction` and `eth_getTransactionReceipt` calls exclusively
//! through endpoints validated by [`hpm_rpc::ErpcClient`] and hardened with
//! [`hpm_rpc::build_strict_erpc_http_client`] (no redirects, no ambient proxies).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, Bytes as AlloyBytes, TxKind, U64, keccak256};
use alloy_rpc_client::RpcClient;
use alloy_rpc_types_eth::TransactionReceipt;
use bytes::Bytes;
use hpm_bridge::{BoundarySubmissionClaim, CrossChainSagaStore, PostAsyncReceiptProbe, SagaRecord};
use hpm_domain::{BoundaryId, Chain, ExecutableId, ExecutionId};
use hpm_execution_ir::model::FeeCeiling;
use hpm_execution_ir::{LoweredBundle, SealedTxEnvelope};
use hpm_rpc::{CanonicalReceipt, ErpcClient, RpcError, build_strict_erpc_http_client};
use url::Url;

use crate::error::{CeilingBreach, ExecError, ExpiryWitness, GateFailureReason};
use crate::gate::{
    AuthorisedAttempt, BroadcastAuthorization, ClaimBindingCheck, ExecutableAuthorization,
    MAX_GATE_AGE_SECS, ReplacementAuthorization, VerifiedExecutionTicket,
    verify_broadcast_authorization_at, verify_persisted_claims_live,
};
use crate::journal::{
    AttemptKind, CURRENT_JOURNAL_SCHEMA_VERSION, ExecutableReservation, ExecutionJournal,
    JournalEntry, ReceiptExecutionStatus, ReceiptLog, SealedTxReservation, SubmissionRail,
    TxConfirmation, TxJournalState, check_fee_bump, executable_row,
};
use crate::signer::{
    Eip1559FeeParams, ExecutionSigner, ExternalWalletMode, SignedEip1559Tx, SignedEnvelope, TxFees,
    UnsignedEip1559Envelope, build_unsigned_eip1559_envelope, sign_sealed_bundle_to_raw_rlp,
    verify_signed_tx_matches_sealed,
};

/// Default maximum number of signed bundle transactions dispatched in a single ordered JSON-RPC
/// 2.0 `eth_sendRawTransaction` batch (`N -> 1` HTTP round-trip for typical bundles).
const DEFAULT_MAX_RAW_TX_BATCH_SIZE: usize = 64;

/// Minimum remaining approval lifetime (in seconds) required to dispatch multiple bundle
/// transactions together in one JSON-RPC batch; within this near-expiry safety margin,
/// transactions fall back to per-transaction live-clock checks before each send (`M1`).
const BATCH_DEADLINE_SAFETY_MARGIN_SECS: u64 = 2;

/// Number of supported chains tracked in per-chain atomic capability arrays.
pub(crate) const CHAIN_SLOT_COUNT: usize = 4;

/// Atomic JSON-RPC batch capability state: not yet probed.
pub(crate) const BATCH_CAPABILITY_UNKNOWN: u8 = 0;

/// Atomic JSON-RPC batch capability state: gateway verified to accept 2+ element JSON-RPC arrays.
pub(crate) const BATCH_CAPABILITY_SUPPORTED: u8 = 1;

/// Atomic JSON-RPC batch capability state: gateway rejects JSON-RPC arrays; use singleton calls.
pub(crate) const BATCH_CAPABILITY_UNSUPPORTED: u8 = 2;

/// Static zero-allocation read-only 2-element `eth_chainId` JSON-RPC 2.0 batch probe.
///
/// Uses 2 elements (not 1) because some gateways accept single-element arrays while rejecting
/// multi-element batches, and strictly avoids mutating state before any `eth_sendRawTransaction`.
const BATCH_CAPABILITY_PROBE_BODY: &[u8] = br#"[{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]},{"jsonrpc":"2.0","id":2,"method":"eth_chainId","params":[]}]"#;

#[inline]
pub(crate) const fn chain_slot(chain: Chain) -> usize {
    match chain {
        Chain::EthereumMainnet => 0,
        Chain::Base => 1,
        Chain::Optimism => 2,
        Chain::ArbitrumOne => 3,
    }
}

/// Resolved per-chain JSON-RPC array batching capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BatchSupport {
    Supported,
    Unsupported,
}

/// Outcome of the strictly read-only 2-element `eth_chainId` JSON-RPC batch capability probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BatchProbeOutcome {
    Supported,
    Unsupported,
    TransientFailure(String),
}

/// Probes whether `url` supports JSON-RPC 2.0 array batching using a strictly read-only 2-element
/// `eth_chainId` array before transmitting any state-mutating `eth_sendRawTransaction`.
pub(crate) async fn probe_json_rpc_batch_support(
    http: &reqwest::Client,
    url: &Url,
) -> BatchProbeOutcome {
    let response = match http
        .post(url.as_str())
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(Bytes::from_static(BATCH_CAPABILITY_PROBE_BODY))
        .send()
        .await
    {
        Ok(resp) => resp,
        Err(err) => {
            return BatchProbeOutcome::TransientFailure(format!("HTTP transport error: {err}"));
        }
    };
    let status = response.status();
    let text = match response.text().await {
        Ok(body) => body,
        Err(err) => {
            return BatchProbeOutcome::TransientFailure(format!("failed reading HTTP body: {err}"));
        }
    };
    if !status.is_success() {
        if is_batch_rejection_http_status(status, &text) {
            return BatchProbeOutcome::Unsupported;
        }
        return BatchProbeOutcome::TransientFailure(format!("HTTP {status}: {text}"));
    }
    classify_batch_probe_text(&text)
}

fn is_batch_rejection_http_status(status: reqwest::StatusCode, body: &str) -> bool {
    if is_batch_rejection_text(body) {
        return true;
    }
    matches!(
        status,
        reqwest::StatusCode::BAD_REQUEST
            | reqwest::StatusCode::METHOD_NOT_ALLOWED
            | reqwest::StatusCode::UNSUPPORTED_MEDIA_TYPE
            | reqwest::StatusCode::UNPROCESSABLE_ENTITY
    )
}

#[inline]
fn contains_batch_rejection_marker_lower(lower: &str) -> bool {
    lower.contains("batch")
        || lower.contains("cannot unmarshal array")
        || lower.contains("expected a sequence")
        || lower.contains("invalid type: sequence")
        || lower.contains("invalid type: map")
        || lower.contains("invalid request")
        || lower.contains("missing field")
        || lower.contains("deserialization")
        || lower.contains("incorrect call context")
        || lower.contains("-32600")
        || lower.contains("-32700")
        || lower.contains("-32602")
}

/// Zero-allocation stack-buffered ASCII case-insensitive detector for JSON-RPC batch rejection
/// markers across HTTP error bodies and JSON-RPC error payloads.
#[inline(never)]
fn is_batch_rejection_text(text: &str) -> bool {
    const CHUNK: usize = 128;
    const OVERLAP: usize = 32;
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if !bytes.iter().any(u8::is_ascii_uppercase) {
        return contains_batch_rejection_marker_lower(text);
    }
    let mut stack = [0u8; CHUNK];
    if let Some(dst) = stack.get_mut(..bytes.len()) {
        for (d, &s) in dst.iter_mut().zip(bytes.iter()) {
            *d = s.to_ascii_lowercase();
        }
        return std::str::from_utf8(dst).is_ok_and(contains_batch_rejection_marker_lower);
    }
    let mut offset = 0usize;
    while offset < bytes.len() {
        let mut end = offset.saturating_add(CHUNK).min(bytes.len());
        while end < bytes.len() && !text.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        let Some(src) = bytes.get(offset..end) else {
            break;
        };
        let Some(dst) = stack.get_mut(..src.len()) else {
            break;
        };
        for (d, &s) in dst.iter_mut().zip(src.iter()) {
            *d = s.to_ascii_lowercase();
        }
        if std::str::from_utf8(dst).is_ok_and(contains_batch_rejection_marker_lower) {
            return true;
        }
        if end == bytes.len() {
            break;
        }
        let mut next = end.saturating_sub(OVERLAP);
        while next > offset && !text.is_char_boundary(next) {
            next = next.saturating_sub(1);
        }
        offset = if next <= offset { end } else { next };
    }
    false
}

#[inline]
fn is_valid_probe_u64_str(s: &str) -> bool {
    if let Some(hex) = s.strip_prefix("0x") {
        let bytes = hex.as_bytes();
        if !bytes.is_empty() && bytes.iter().all(u8::is_ascii_hexdigit) {
            let sig = bytes
                .iter()
                .position(|&b| b != b'0')
                .map_or(0, |i| bytes.len().saturating_sub(i));
            return sig <= 16;
        }
    }
    s.parse::<U64>().is_ok()
}

#[inline]
const fn swar_json_special_mask(w: u64) -> u64 {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let has_ctrl = w.wrapping_sub(0x2020_2020_2020_2020) & !w & HI;
    let xq = w ^ 0x2222_2222_2222_2222;
    let xb = w ^ 0x5C5C_5C5C_5C5C_5C5C;
    has_ctrl | (xq.wrapping_sub(LO) & !xq & HI) | (xb.wrapping_sub(LO) & !xb & HI)
}

#[inline]
fn first_marked_json_lane(mask: u64) -> usize {
    #[cfg(target_endian = "little")]
    let bits = mask.trailing_zeros();
    #[cfg(target_endian = "big")]
    let bits = mask.leading_zeros();
    usize::try_from(bits >> 3).unwrap_or(0)
}

#[inline]
fn skip_probe_json_ws(bytes: &[u8], pos: &mut usize) {
    while bytes
        .get(*pos)
        .is_some_and(|&b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
    {
        *pos = pos.saturating_add(1);
    }
}

fn scan_plain_probe_str<'a>(raw: &'a str, pos: &mut usize) -> Option<&'a str> {
    let bytes = raw.as_bytes();
    if *bytes.get(*pos)? != b'"' {
        return None;
    }
    let start = pos.saturating_add(1);
    let mut i = start;
    while i < bytes.len() {
        while let Some(Ok(arr)) = bytes.get(i..i.saturating_add(8)).map(<[u8; 8]>::try_from) {
            let mask = swar_json_special_mask(u64::from_ne_bytes(arr));
            if mask != 0 {
                i = i.saturating_add(first_marked_json_lane(mask));
                break;
            }
            i = i.saturating_add(8);
        }
        let &b = bytes.get(i)?;
        if b == b'"' {
            *pos = i.saturating_add(1);
            return raw.get(start..i);
        }
        if b < 0x20 || b == b'\\' {
            return None;
        }
        i = i.saturating_add(1);
    }
    None
}

fn skip_probe_json_str_strict(bytes: &[u8], pos: &mut usize) -> Option<()> {
    if *bytes.get(*pos)? != b'"' {
        return None;
    }
    let mut i = pos.saturating_add(1);
    while i < bytes.len() {
        while let Some(Ok(arr)) = bytes.get(i..i.saturating_add(8)).map(<[u8; 8]>::try_from) {
            let mask = swar_json_special_mask(u64::from_ne_bytes(arr));
            if mask != 0 {
                i = i.saturating_add(first_marked_json_lane(mask));
                break;
            }
            i = i.saturating_add(8);
        }
        let &b = bytes.get(i)?;
        if b == b'"' {
            *pos = i.saturating_add(1);
            return Some(());
        }
        if b == b'\\' {
            let &esc = bytes.get(i.saturating_add(1))?;
            if matches!(esc, b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') {
                i = i.saturating_add(2);
                continue;
            }
            return None;
        }
        if b < 0x20 {
            return None;
        }
        i = i.saturating_add(1);
    }
    None
}

fn parse_probe_json_i64_strict(raw: &str, pos: &mut usize) -> Option<i64> {
    let bytes = raw.as_bytes();
    let start = *pos;
    let mut i = start;
    if bytes.get(i) == Some(&b'-') {
        i = i.saturating_add(1);
    }
    match *bytes.get(i)? {
        b'0' => {
            i = i.saturating_add(1);
            if bytes.get(i).is_some_and(u8::is_ascii_digit) {
                return None;
            }
        }
        b'1'..=b'9' => {
            i = i.saturating_add(1);
            while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                i = i.saturating_add(1);
            }
        }
        _ => return None,
    }
    if bytes
        .get(i)
        .is_some_and(|&b| matches!(b, b'.' | b'e' | b'E'))
    {
        return None;
    }
    let val = raw.get(start..i)?.parse::<i64>().ok()?;
    *pos = i;
    Some(val)
}

fn skip_probe_json_lit(bytes: &[u8], pos: &mut usize, lit: &[u8]) -> Option<()> {
    if bytes.get(*pos..pos.saturating_add(lit.len())) != Some(lit) {
        return None;
    }
    *pos = pos.saturating_add(lit.len());
    Some(())
}

#[derive(Clone, Copy)]
enum ProbeSkipState {
    Value,
    AfterValue,
    ObjKey,
}

fn skip_probe_json_value_strict(raw: &str, pos: &mut usize) -> Option<()> {
    let bytes = raw.as_bytes();
    let mut stack = [0u8; 32];
    let mut depth = 0usize;
    let mut state = ProbeSkipState::Value;

    loop {
        match state {
            ProbeSkipState::Value => {
                skip_probe_json_ws(bytes, pos);
                match *bytes.get(*pos)? {
                    b'"' => {
                        skip_probe_json_str_strict(bytes, pos)?;
                        state = ProbeSkipState::AfterValue;
                    }
                    b'{' | b'[' => {
                        let is_obj = *bytes.get(*pos)? == b'{';
                        let close = if is_obj { b'}' } else { b']' };
                        *pos = pos.saturating_add(1);
                        skip_probe_json_ws(bytes, pos);
                        if bytes.get(*pos) == Some(&close) {
                            *pos = pos.saturating_add(1);
                            state = ProbeSkipState::AfterValue;
                        } else {
                            *stack.get_mut(depth)? = close;
                            depth = depth.saturating_add(1);
                            state = if is_obj {
                                ProbeSkipState::ObjKey
                            } else {
                                ProbeSkipState::Value
                            };
                        }
                    }
                    b't' => {
                        skip_probe_json_lit(bytes, pos, b"true")?;
                        state = ProbeSkipState::AfterValue;
                    }
                    b'f' => {
                        skip_probe_json_lit(bytes, pos, b"false")?;
                        state = ProbeSkipState::AfterValue;
                    }
                    b'n' => {
                        skip_probe_json_lit(bytes, pos, b"null")?;
                        state = ProbeSkipState::AfterValue;
                    }
                    b'-' | b'0'..=b'9' => {
                        let _ = parse_probe_json_i64_strict(raw, pos)?;
                        state = ProbeSkipState::AfterValue;
                    }
                    _ => return None,
                }
            }
            ProbeSkipState::ObjKey => {
                skip_probe_json_str_strict(bytes, pos)?;
                skip_probe_json_ws(bytes, pos);
                if *bytes.get(*pos)? != b':' {
                    return None;
                }
                *pos = pos.saturating_add(1);
                state = ProbeSkipState::Value;
            }
            ProbeSkipState::AfterValue => {
                if depth == 0 {
                    return Some(());
                }
                skip_probe_json_ws(bytes, pos);
                let close = *stack.get(depth.saturating_sub(1))?;
                let next = *bytes.get(*pos)?;
                if next == close {
                    *pos = pos.saturating_add(1);
                    depth = depth.saturating_sub(1);
                } else if next == b',' {
                    *pos = pos.saturating_add(1);
                    skip_probe_json_ws(bytes, pos);
                    state = if close == b'}' {
                        ProbeSkipState::ObjKey
                    } else {
                        ProbeSkipState::Value
                    };
                } else {
                    return None;
                }
            }
        }
    }
}

#[derive(Clone, Copy, Default)]
struct ParsedRpcError<'a> {
    present: bool,
    code: Option<i64>,
    msg: Option<&'a str>,
    msg_escaped: bool,
}

fn scan_probe_error_object<'a>(raw: &'a str, pos: &mut usize) -> Option<ParsedRpcError<'a>> {
    let bytes = raw.as_bytes();
    if *bytes.get(*pos)? != b'{' {
        return None;
    }
    *pos = pos.saturating_add(1);
    skip_probe_json_ws(bytes, pos);
    let mut err = ParsedRpcError {
        present: true,
        ..ParsedRpcError::default()
    };
    if bytes.get(*pos) == Some(&b'}') {
        *pos = pos.saturating_add(1);
        return Some(err);
    }
    let mut seen_code = false;
    let mut seen_msg = false;
    loop {
        let key = scan_plain_probe_str(raw, pos)?;
        skip_probe_json_ws(bytes, pos);
        if *bytes.get(*pos)? != b':' {
            return None;
        }
        *pos = pos.saturating_add(1);
        skip_probe_json_ws(bytes, pos);
        match key {
            "code" => {
                if seen_code {
                    return None;
                }
                seen_code = true;
                if bytes
                    .get(*pos)
                    .is_some_and(|&b| b == b'-' || b.is_ascii_digit())
                {
                    err.code = Some(parse_probe_json_i64_strict(raw, pos)?);
                } else {
                    skip_probe_json_value_strict(raw, pos)?;
                }
            }
            "message" => {
                if seen_msg {
                    return None;
                }
                seen_msg = true;
                if bytes.get(*pos) == Some(&b'"') {
                    let saved = *pos;
                    if let Some(s) = scan_plain_probe_str(raw, pos) {
                        err.msg = Some(s);
                    } else {
                        *pos = saved;
                        skip_probe_json_str_strict(bytes, pos)?;
                        err.msg_escaped = true;
                    }
                } else {
                    skip_probe_json_value_strict(raw, pos)?;
                }
            }
            _ if bytes.get(*pos) == Some(&b'"') => skip_probe_json_str_strict(bytes, pos)?,
            _ => skip_probe_json_value_strict(raw, pos)?,
        }
        skip_probe_json_ws(bytes, pos);
        match *bytes.get(*pos)? {
            b',' => {
                *pos = pos.saturating_add(1);
                skip_probe_json_ws(bytes, pos);
            }
            b'}' => {
                *pos = pos.saturating_add(1);
                return Some(err);
            }
            _ => return None,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct ParsedProbeItem<'a> {
    id: Option<u64>,
    error: ParsedRpcError<'a>,
    result_valid_u64: bool,
}

fn scan_probe_item_object<'a>(raw: &'a str, pos: &mut usize) -> Option<ParsedProbeItem<'a>> {
    let bytes = raw.as_bytes();
    if *bytes.get(*pos)? != b'{' {
        return None;
    }
    *pos = pos.saturating_add(1);
    skip_probe_json_ws(bytes, pos);
    let mut item = ParsedProbeItem::default();
    if bytes.get(*pos) == Some(&b'}') {
        *pos = pos.saturating_add(1);
        return Some(item);
    }
    let mut seen_mask = 0u8;
    loop {
        let key = scan_plain_probe_str(raw, pos)?;
        skip_probe_json_ws(bytes, pos);
        if *bytes.get(*pos)? != b':' {
            return None;
        }
        *pos = pos.saturating_add(1);
        skip_probe_json_ws(bytes, pos);
        match key {
            "id" => {
                if (seen_mask & 1) != 0 {
                    return None;
                }
                seen_mask |= 1;
                if bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
                    let v = parse_probe_json_i64_strict(raw, pos)?;
                    item.id = u64::try_from(v).ok();
                } else {
                    skip_probe_json_value_strict(raw, pos)?;
                }
            }
            "error" => {
                if (seen_mask & 2) != 0 {
                    return None;
                }
                seen_mask |= 2;
                match bytes.get(*pos) {
                    Some(&b'n') => skip_probe_json_lit(bytes, pos, b"null")?,
                    Some(&b'{') => item.error = scan_probe_error_object(raw, pos)?,
                    _ => {
                        skip_probe_json_value_strict(raw, pos)?;
                        item.error.present = true;
                    }
                }
            }
            "result" => {
                if (seen_mask & 4) != 0 {
                    return None;
                }
                seen_mask |= 4;
                if bytes.get(*pos) == Some(&b'"') {
                    let s = scan_plain_probe_str(raw, pos)?;
                    item.result_valid_u64 = is_valid_probe_u64_str(s);
                } else {
                    skip_probe_json_value_strict(raw, pos)?;
                }
            }
            _ if bytes.get(*pos) == Some(&b'"') => skip_probe_json_str_strict(bytes, pos)?,
            _ => skip_probe_json_value_strict(raw, pos)?,
        }
        skip_probe_json_ws(bytes, pos);
        match *bytes.get(*pos)? {
            b',' => {
                *pos = pos.saturating_add(1);
                skip_probe_json_ws(bytes, pos);
            }
            b'}' => {
                *pos = pos.saturating_add(1);
                return Some(item);
            }
            _ => return None,
        }
    }
}

fn evaluate_parsed_probe_items(items: [ParsedProbeItem<'_>; 2]) -> Option<BatchProbeOutcome> {
    let mut saw_id_1 = false;
    let mut saw_id_2 = false;
    for item in items {
        match item.id {
            Some(1) if !saw_id_1 => saw_id_1 = true,
            Some(2) if !saw_id_2 => saw_id_2 = true,
            _ => return Some(BatchProbeOutcome::Unsupported),
        }
        if item.error.present {
            if item.error.code == Some(-32601) {
                continue;
            }
            if matches!(item.error.code, Some(-32600 | -32700 | -32602)) {
                return Some(BatchProbeOutcome::Unsupported);
            }
            if item.error.msg_escaped {
                return None;
            }
            if item.error.msg.is_some_and(is_batch_rejection_text) {
                return Some(BatchProbeOutcome::Unsupported);
            }
            // Defer transient RPC errors to serde_json::Value so Display formatting matches 1:1.
            return None;
        }
        if !item.result_valid_u64 {
            return Some(BatchProbeOutcome::Unsupported);
        }
    }
    Some(if saw_id_1 && saw_id_2 {
        BatchProbeOutcome::Supported
    } else {
        BatchProbeOutcome::Unsupported
    })
}

/// Zero-DOM, zero-allocation single-pass classifier for JSON-RPC 2.0 batch capability probes.
/// Strictly validates the full JSON payload and returns `None` on invalid JSON, transient errors
/// needing exact `serde_json::Value` Display formatting, duplicate keys, escaped keys, floats, or
/// deep nesting so [`classify_batch_probe_text`] transparently falls back to `serde_json`.
fn try_classify_batch_probe_fast(raw: &str) -> Option<BatchProbeOutcome> {
    let bytes = raw.as_bytes();
    let mut pos = 0usize;
    skip_probe_json_ws(bytes, &mut pos);
    match *bytes.get(pos)? {
        b'[' => {
            pos = pos.saturating_add(1);
            skip_probe_json_ws(bytes, &mut pos);
            if bytes.get(pos) == Some(&b']') {
                pos = pos.saturating_add(1);
                skip_probe_json_ws(bytes, &mut pos);
                return (pos == bytes.len()).then_some(BatchProbeOutcome::Unsupported);
            }
            let mut items = [ParsedProbeItem::default(); 2];
            let mut count = 0usize;
            let mut all_objects = true;
            loop {
                if count < 2 && bytes.get(pos) == Some(&b'{') {
                    *items.get_mut(count)? = scan_probe_item_object(raw, &mut pos)?;
                } else {
                    if count < 2 {
                        all_objects = false;
                    }
                    skip_probe_json_value_strict(raw, &mut pos)?;
                }
                count = count.saturating_add(1);
                skip_probe_json_ws(bytes, &mut pos);
                match *bytes.get(pos)? {
                    b',' => {
                        pos = pos.saturating_add(1);
                        skip_probe_json_ws(bytes, &mut pos);
                    }
                    b']' => {
                        pos = pos.saturating_add(1);
                        break;
                    }
                    _ => return None,
                }
            }
            skip_probe_json_ws(bytes, &mut pos);
            if pos != bytes.len() {
                return None;
            }
            if count != 2 || !all_objects {
                return Some(BatchProbeOutcome::Unsupported);
            }
            evaluate_parsed_probe_items(items)
        }
        b'{' => {
            let root = scan_probe_item_object(raw, &mut pos)?;
            skip_probe_json_ws(bytes, &mut pos);
            if pos != bytes.len() {
                return None;
            }
            if !root.error.present {
                return Some(BatchProbeOutcome::Unsupported);
            }
            if matches!(root.error.code, Some(-32600 | -32700 | -32602))
                || is_batch_rejection_text(raw)
            {
                return Some(BatchProbeOutcome::Unsupported);
            }
            None
        }
        _ => {
            skip_probe_json_value_strict(raw, &mut pos)?;
            skip_probe_json_ws(bytes, &mut pos);
            (pos == bytes.len()).then_some(BatchProbeOutcome::Unsupported)
        }
    }
}

#[inline(never)]
fn classify_batch_probe_text(text: &str) -> BatchProbeOutcome {
    if let Some(outcome) = try_classify_batch_probe_fast(text) {
        return outcome;
    }
    let parsed: serde_json::Value = match serde_json::from_str(text) {
        Ok(val) => val,
        Err(err) => {
            if is_batch_rejection_text(text) {
                return BatchProbeOutcome::Unsupported;
            }
            return BatchProbeOutcome::TransientFailure(format!(
                "invalid JSON-RPC batch probe response: {err}"
            ));
        }
    };
    classify_batch_probe_json(&parsed, text)
}

fn classify_batch_probe_json(parsed: &serde_json::Value, raw_text: &str) -> BatchProbeOutcome {
    let Some(items) = parsed.as_array() else {
        // Distinguish explicit JSON-RPC batch rejection (-32600/-32700/-32602 or batch text) and
        // non-error singleton replies from transient HTTP-200 upstream/rate-limit RPC errors
        // (e.g. -32005 / -32603), so transient blips fail closed without poisoning the cache.
        if let Some(rpc_err) = parsed.get("error")
            && !rpc_err.is_null()
        {
            let code = rpc_err.get("code").and_then(serde_json::Value::as_i64);
            if matches!(code, Some(-32600 | -32700 | -32602)) || is_batch_rejection_text(raw_text) {
                return BatchProbeOutcome::Unsupported;
            }
            return BatchProbeOutcome::TransientFailure(format!(
                "JSON-RPC error during batch probe: {rpc_err}"
            ));
        }
        return BatchProbeOutcome::Unsupported;
    };
    if items.len() != 2 {
        return BatchProbeOutcome::Unsupported;
    }
    let mut saw_id_1 = false;
    let mut saw_id_2 = false;
    for item in items {
        let Some(id) = item.get("id").and_then(serde_json::Value::as_u64) else {
            return BatchProbeOutcome::Unsupported;
        };
        match id {
            1 if !saw_id_1 => saw_id_1 = true,
            2 if !saw_id_2 => saw_id_2 = true,
            _ => return BatchProbeOutcome::Unsupported,
        }
        match classify_chain_id_probe_item(item) {
            BatchProbeOutcome::Supported => {}
            other => return other,
        }
    }
    if saw_id_1 && saw_id_2 {
        BatchProbeOutcome::Supported
    } else {
        BatchProbeOutcome::Unsupported
    }
}

fn classify_chain_id_probe_item(item: &serde_json::Value) -> BatchProbeOutcome {
    if let Some(rpc_err) = item.get("error")
        && !rpc_err.is_null()
    {
        let code = rpc_err.get("code").and_then(serde_json::Value::as_i64);
        // A `-32601` (method not found) on both per-id entries inside a 2-element JSON array
        // proves the gateway parsed and dispatched each batch item individually even if a minimal
        // upstream/mock does not expose `eth_chainId`.
        if code == Some(-32601) {
            return BatchProbeOutcome::Supported;
        }
        let msg = rpc_err
            .get("message")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if matches!(code, Some(-32600 | -32700 | -32602)) || is_batch_rejection_text(msg) {
            return BatchProbeOutcome::Unsupported;
        }
        return BatchProbeOutcome::TransientFailure(format!(
            "JSON-RPC error inside batch probe item: {rpc_err}"
        ));
    }
    if item
        .get("result")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|hex_str| hex_str.parse::<U64>().is_ok())
    {
        BatchProbeOutcome::Supported
    } else {
        BatchProbeOutcome::Unsupported
    }
}

/// Single signed and broadcast transaction record returned inside [`BroadcastReceipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BroadcastedTx {
    /// Zero-based transaction index in `LoweredBundle::transactions`.
    pub tx_index: u32,
    /// Leased sender nonce.
    pub nonce: u64,
    /// Verified EIP-2718 transaction hash (`keccak256(raw_eip2718)`).
    pub tx_hash: B256,
    /// `SealedTxEnvelope::tx_digest(chain, sender)`.
    pub tx_envelope_hash: B256,
    /// Exact EIP-2718 raw wire bytes submitted via `eth_sendRawTransaction`.
    pub raw_eip2718: Bytes,
}

/// Complete receipt returned by [`Broadcaster::broadcast_bundle`].
///
/// Produced ONLY after every transaction in the bundle passed pre-broadcast gating, byte-identity
/// verification, durable `redb` journaling, and `eth_sendRawTransaction` submission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BroadcastReceipt {
    /// Verified canonical [`ExecutionId`].
    pub execution_id: ExecutionId,
    /// Verified operator `approval_digest`.
    pub approval_digest: B256,
    /// Target chain.
    pub chain: Chain,
    /// Verified sender EOA address.
    pub sender: Address,
    /// Ordered broadcast records matching `bundle.transactions` 1:1.
    pub transactions: Vec<BroadcastedTx>,
}

/// What [`Broadcaster::submit_executable`] or [`Broadcaster::submit_replacement`] sent.
///
/// One attempt at an executable's nonce, journaled and accepted by the node, not yet included
/// (design §13.1, exec → runtime). The runtime polls [`Broadcaster::reconcile_journal_entry`] on
/// the row [`crate::executable_row`] names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubmitOutcome {
    /// The executable.
    pub executable: ExecutableId,
    /// Its step in the run.
    pub step: u16,
    /// What was sent.
    pub attempt: AttemptKind,
    /// Its chain.
    pub chain: Chain,
    /// Its sender.
    pub sender: Address,
    /// The nonce used.
    pub nonce: u64,
    /// Hash of the sent transaction.
    pub tx_hash: B256,
}

/// Crash-recovery reconciliation result for a pending [`JournalEntry`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed crash-recovery reconciliation outcome ontology"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReconciliationOutcome {
    /// Transaction receipt was verified on a canonical block and journaled as `Confirmed`.
    Confirmed {
        /// Confirmed transaction hash.
        tx_hash: B256,
        /// Canonical block hash.
        block_hash: B256,
        /// Canonical block height.
        block_number: u64,
        /// EVM execution receipt status (`1` = success, `0` = reverted).
        evm_succeeded: bool,
        /// Every log of the receipt, in block order (journal schema 3; empty for a bundle row
        /// confirmed before it).
        logs: Vec<ReceiptLog>,
    },
    /// Previously confirmed block hash was evicted by a chain reorg; journal marked `Reorged`.
    Reorged {
        /// Affected transaction hash.
        tx_hash: B256,
        /// Evicted non-canonical block hash.
        evicted_block_hash: B256,
    },
    /// Transaction receipt not yet present, and sender's onchain nonce has already advanced past
    /// this leased nonce (another tx consumed it). NEVER auto-rebroadcast!
    NonceConsumedByOtherTx {
        /// Leased nonce that was consumed externally.
        leased_nonce: u64,
        /// Current canonical onchain nonce.
        onchain_nonce: u64,
    },
    /// Transaction receipt not yet present and onchain nonce has not passed this leased nonce.
    StillPending {
        /// Leased nonce.
        leased_nonce: u64,
        /// Current canonical onchain nonce.
        onchain_nonce: u64,
    },
    /// Entry was already terminal (`Replaced`).
    AlreadyReplaced {
        /// Replacement transaction hash.
        replacement_tx_hash: B256,
    },
}

/// Closed live-clock source used by [`Broadcaster`] to re-check `FC-01` certificate and `FC-07`
/// boundary-approval expirations immediately before EVERY `eth_sendRawTransaction` call (`M1`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed static-dispatch broadcast clock ontology separating production wall-clock from deterministic tests"
)]
#[derive(Clone, Debug)]
pub enum BroadcastClock {
    /// Production wall-clock backed by [`SystemTime::now()`] (default for [`Broadcaster::new`]).
    SystemWallClock,
    /// Deterministic atomic Unix-seconds clock for unit/integration tests and mid-bundle expiry
    /// simulations (never used in production unless explicitly injected via
    /// [`Broadcaster::with_clock`]).
    Deterministic(Arc<AtomicU64>),
}

impl BroadcastClock {
    /// Reads the current Unix timestamp in seconds.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::ClockError`] if [`SystemTime::now()`] precedes [`UNIX_EPOCH`].
    pub fn now_unix_secs(&self) -> Result<u64, ExecError> {
        match self {
            Self::SystemWallClock => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|dur| dur.as_secs())
                .map_err(|_| {
                    ExecError::ClockError(Cow::Borrowed("system wall-clock precedes UNIX_EPOCH"))
                }),
            Self::Deterministic(atom) => Ok(atom.load(Ordering::SeqCst)),
        }
    }
}

/// `ExecutionId`-gated broadcaster with durable `redb` journaling and live-clock expiry checks.
///
/// Unites [`verify_broadcast_authorization_at`], [`verify_signed_tx_matches_sealed`],
/// [`ExecutionJournal`] (`redb` `Durability::Immediate`), live-clock per-tx expiry enforcement
/// (`M1`), and hardened `hpm-rpc` JSON-RPC submission.
pub struct Broadcaster {
    erpc: ErpcClient,
    http: reqwest::Client,
    tx_clients: BTreeMap<Chain, RpcClient>,
    journal: ExecutionJournal,
    clock: BroadcastClock,
    max_send_batch_size: usize,
    batch_capability: [AtomicU8; CHAIN_SLOT_COUNT],
}

impl fmt::Debug for Broadcaster {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Broadcaster")
            .field("erpc", &self.erpc)
            .field("journal", &self.journal)
            .field("clock", &self.clock)
            .field("max_send_batch_size", &self.max_send_batch_size)
            .finish_non_exhaustive()
    }
}

impl Broadcaster {
    /// Constructs a [`Broadcaster`] backed exclusively by the validated endpoints inside `erpc`,
    /// a durable [`ExecutionJournal`], and the live [`BroadcastClock::SystemWallClock`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::Rpc`] if constructing the hardened no-redirect/no-proxy HTTP client
    /// fails.
    pub fn new(erpc: ErpcClient, journal: ExecutionJournal) -> Result<Self, ExecError> {
        Self::with_clock(erpc, journal, BroadcastClock::SystemWallClock)
    }

    /// Constructs a [`Broadcaster`] with an explicit [`BroadcastClock`] (useful for deterministic
    /// tests simulating mid-bundle deadline rollover).
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::Rpc`] if constructing the hardened no-redirect/no-proxy HTTP client
    /// fails.
    pub fn with_clock(
        erpc: ErpcClient,
        journal: ExecutionJournal,
        clock: BroadcastClock,
    ) -> Result<Self, ExecError> {
        let http = build_strict_erpc_http_client()?;
        let mut tx_clients = BTreeMap::new();
        for (&chain, url) in erpc.config().endpoints() {
            let client = RpcClient::new_http_with_client(http.clone(), url.clone());
            tx_clients.insert(chain, client);
        }
        Ok(Self {
            erpc,
            http,
            tx_clients,
            journal,
            clock,
            max_send_batch_size: DEFAULT_MAX_RAW_TX_BATCH_SIZE,
            batch_capability: [const { AtomicU8::new(BATCH_CAPABILITY_UNKNOWN) }; CHAIN_SLOT_COUNT],
        })
    }

    /// Overrides the maximum number of signed bundle transactions sent per ordered JSON-RPC 2.0
    /// `eth_sendRawTransaction` batch (clamped to `>= 1`; setting `1` disables multi-tx batching).
    #[must_use]
    pub fn with_max_send_batch_size(mut self, max_batch_size: usize) -> Self {
        self.max_send_batch_size = max_batch_size.max(1);
        self
    }

    /// Borrows the underlying [`ErpcClient`].
    #[must_use]
    pub const fn erpc(&self) -> &ErpcClient {
        &self.erpc
    }

    /// Borrows the underlying durable [`ExecutionJournal`].
    #[must_use]
    pub const fn journal(&self) -> &ExecutionJournal {
        &self.journal
    }

    /// Returns the live effective Unix timestamp `max(clock_now, caller_now_unix_secs)` so neither
    /// stale queued caller timestamps nor wall-clock rollover can bypass expiry enforcement (`M1`).
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::ClockError`] if the underlying wall clock cannot be read.
    pub fn effective_now_unix_secs(&self, caller_now_unix_secs: u64) -> Result<u64, ExecError> {
        Ok(self.clock.now_unix_secs()?.max(caller_now_unix_secs))
    }

    /// Verifies the full pre-broadcast safety gate (`FC-01` + `FC-07`) and exports unsigned
    /// EIP-1559 envelopes for out-of-process wallet signing (EIP-1193 / `WalletConnect` / QR).
    ///
    /// Never leases nonces or touches any private key material.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] if pre-broadcast authorization fails or `wallet_sender` disagrees
    /// with `auth.bundle.sender`.
    pub fn prepare_unsigned_bundle(
        &self,
        auth: &BroadcastAuthorization<'_>,
        wallet_sender: Address,
        wallet_mode: ExternalWalletMode,
    ) -> Result<Vec<UnsignedEip1559Envelope>, ExecError> {
        let now = self.effective_now_unix_secs(auth.now_unix_secs)?;
        let ticket = verify_broadcast_authorization_at(auth, now)?;
        if wallet_sender != ticket.sender() {
            return Err(ExecError::SenderMismatch {
                expected: ticket.sender(),
                signer: wallet_sender,
            });
        }
        let fees = Eip1559FeeParams {
            max_fee_per_gas: auth.bundle.max_fee_per_gas,
            max_priority_fee_per_gas: auth.bundle.max_priority_fee_per_gas,
            gas_limit: auth.bundle.gas_limit,
        };
        let mut envelopes = Vec::with_capacity(auth.bundle.transactions.len());
        for (idx, sealed) in auth.bundle.transactions.iter().enumerate() {
            let tx_index = u32::try_from(idx).map_err(|_| {
                ExecError::IrValidation(hpm_execution_ir::IrError::CapacityExceeded)
            })?;
            envelopes.push(build_unsigned_eip1559_envelope(
                ticket.execution_id(),
                tx_index,
                ticket.chain(),
                ticket.sender(),
                sealed,
                fees,
                wallet_mode,
            ));
        }
        Ok(envelopes)
    }

    /// Executes the full fail-closed broadcast pipeline for `auth.bundle`:
    ///
    /// 1. Pre-broadcast safety gate evaluated against the live [`BroadcastClock`] (`M1`).
    /// 2. Sender address verification (`signer.address() == bundle.sender`).
    /// 3. Per-transaction signing via `signer` -> full EIP-2718 decode + `k256` recovery +
    ///    byte-identity check against [`hpm_execution_ir::SealedTxEnvelope`].
    /// 4. Atomic `redb` `Durability::Immediate` Journal-Before-Broadcast persisting exact
    ///    `raw_eip2718` bytes (`M3`) + [`crate::NonceLease`] (idempotently resumable for identical
    ///    crash-before-send transactions).
    /// 5. Immediate pre-send live-clock expiry re-check (`M1`) followed by RPC-only
    ///    `eth_sendRawTransaction` via `hpm-rpc` validated endpoint, verifying returned tx hash
    ///    matches `keccak256(raw_eip2718)` before updating the journal to `Broadcasted`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] on any safety gate, custody, byte-identity, nonce-lease, journal,
    /// expiry, or RPC failure.
    pub async fn broadcast_bundle(
        &self,
        auth: &BroadcastAuthorization<'_>,
        signer: &ExecutionSigner,
    ) -> Result<BroadcastReceipt, ExecError> {
        let ceiling = FeeCeiling {
            max_fee_per_gas: auth.bundle.max_fee_per_gas,
            max_priority_fee_per_gas: auth.bundle.max_priority_fee_per_gas,
        };
        self.broadcast_bundle_with_fee_ceiling(auth, signer, &ceiling)
            .await
    }

    /// Executes the full fail-closed broadcast pipeline for `auth.bundle`, persisting an explicit
    /// operator-approved EIP-1559 `approved_fee_ceiling` into `ExecutionJournal` (`R2-P0-#4`) so
    /// subsequent [`Self::replace_unconfirmed_entry`] calls are bounded by
    /// `min(approved_fee_ceiling, caller_fee_ceiling)`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] on any safety gate, fee-ceiling, custody, byte-identity, nonce-lease,
    /// journal, expiry, or RPC failure.
    pub async fn broadcast_bundle_with_fee_ceiling(
        &self,
        auth: &BroadcastAuthorization<'_>,
        signer: &ExecutionSigner,
        approved_fee_ceiling: &FeeCeiling,
    ) -> Result<BroadcastReceipt, ExecError> {
        let initial_now = self.effective_now_unix_secs(auth.now_unix_secs)?;
        let ticket = verify_broadcast_authorization_at(auth, initial_now)?;
        validate_approved_bundle_fee_ceiling(
            ticket.execution_id(),
            auth.bundle,
            approved_fee_ceiling,
        )?;
        if signer.address() != ticket.sender() {
            return Err(ExecError::SenderMismatch {
                expected: ticket.sender(),
                signer: signer.address(),
            });
        }
        if signer.is_external() {
            return Err(ExecError::ExternalSigningRequired {
                sender: signer.address(),
            });
        }

        let fees = Eip1559FeeParams {
            max_fee_per_gas: auth.bundle.max_fee_per_gas,
            max_priority_fee_per_gas: auth.bundle.max_priority_fee_per_gas,
            gas_limit: auth.bundle.gas_limit,
        };

        let signed_txs =
            sign_sealed_bundle_to_raw_rlp(signer, ticket.chain(), &auth.bundle.transactions, fees)?;

        self.verify_journal_and_submit_raw(
            auth,
            &ticket,
            EnvelopeVerificationInput::InProcessSigned(&signed_txs),
            *approved_fee_ceiling,
        )
        .await
    }

    /// Broadcasts externally signed EIP-2718 raw RLP transactions (produced by EIP-1193,
    /// `WalletConnect`, or air-gapped QR wallets) through the IDENTICAL pre-broadcast safety gate,
    /// live-clock expiry enforcement (`M1`), byte-identity verification against
    /// [`hpm_execution_ir::SealedTxEnvelope`], durable `redb` Journal-Before-Broadcast (`M3`), and
    /// RPC-only `eth_sendRawTransaction` path.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] if pre-broadcast authorization fails, transaction count differs, ANY
    /// single signed field disagrees with `SealedTxEnvelope`, signer recovery disagrees with
    /// `bundle.sender`, nonce leasing conflicts, approval expires mid-bundle, or RPC broadcast
    /// fails.
    pub async fn broadcast_externally_signed_bundle(
        &self,
        auth: &BroadcastAuthorization<'_>,
        raw_eip2718_txs: &[Bytes],
    ) -> Result<BroadcastReceipt, ExecError> {
        let ceiling = FeeCeiling {
            max_fee_per_gas: auth.bundle.max_fee_per_gas,
            max_priority_fee_per_gas: auth.bundle.max_priority_fee_per_gas,
        };
        self.broadcast_externally_signed_bundle_with_fee_ceiling(auth, raw_eip2718_txs, &ceiling)
            .await
    }

    /// Broadcasts externally signed EIP-2718 raw RLP transactions while persisting an explicit
    /// operator-approved EIP-1559 `approved_fee_ceiling` into `ExecutionJournal` (`R2-P0-#4`).
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] on any pre-broadcast safety gate, fee-ceiling, wire-byte parity,
    /// nonce-lease, expiry, or RPC failure.
    pub async fn broadcast_externally_signed_bundle_with_fee_ceiling(
        &self,
        auth: &BroadcastAuthorization<'_>,
        raw_eip2718_txs: &[Bytes],
        approved_fee_ceiling: &FeeCeiling,
    ) -> Result<BroadcastReceipt, ExecError> {
        let initial_now = self.effective_now_unix_secs(auth.now_unix_secs)?;
        let ticket = verify_broadcast_authorization_at(auth, initial_now)?;
        validate_approved_bundle_fee_ceiling(
            ticket.execution_id(),
            auth.bundle,
            approved_fee_ceiling,
        )?;
        self.verify_journal_and_submit_raw(
            auth,
            &ticket,
            EnvelopeVerificationInput::ExternallySigned(raw_eip2718_txs),
            *approved_fee_ceiling,
        )
        .await
    }

    /// Resumes an unsubmitted `ReservedPendingBroadcast` journal entry directly from its durable
    /// `raw_eip2718` bytes persisted in `redb` (`R2-B1`, `M3`), recovering from a crash between
    /// journal commit and `eth_sendRawTransaction` without stranding the leased nonce.
    ///
    /// Strictly enforces WITHOUT accepting any caller deadline override:
    /// - Entry is `ReservedPendingBroadcast`, schema v2 (`>= CURRENT_JOURNAL_SCHEMA_VERSION`),
    ///   non-empty `raw_eip2718` matching `keccak256(raw_eip2718) == raw_tx_digest`, and non-zero
    ///   persisted `(bundle_expires_at_unix_secs, approval_expires_at_unix_secs)`.
    /// - Live [`BroadcastClock`] is strictly `< bundle_expires_at_unix_secs` AND `<
    ///   approval_expires_at_unix_secs` BEFORE receipt/nonce checks AND again IMMEDIATELY BEFORE
    ///   `eth_sendRawTransaction`.
    /// - For Wave 1+ / cross-chain entries (`entry.wave > 0 || !entry.required_boundaries.is_empty()`),
    ///   requires `saga_store = Some(store)` and verifies EVERY persisted [`crate::PersistedBoundaryClaimRef`]
    ///   LIVE against `CrossChainSagaStore` (`PostAsyncApproved`, unexpired, active claim,
    ///   `envelopes_authenticated == true`, exact bound tx hash) BEFORE receipt/nonce checks AND
    ///   again IMMEDIATELY BEFORE `eth_sendRawTransaction`!
    /// - **Crash-Between-Journal-And-Bind Recovery (`R5-M1`, `R6-M1`, `R6-M2`)**: If a process
    ///   crashed AFTER `reserve_bundle_nonces_and_journal_txs` committed and BEFORE
    ///   `bind_submission_claims_envelopes_atomic` ran (dropping the in-memory
    ///   `BoundarySubmissionClaim`), first checks `eth_getTransactionReceipt(entry.raw_tx_digest)`
    ///   AND `eth_getTransactionCount(entry.sender)` BEFORE mutating any claim so a superseded
    ///   nonce (`receipt.is_none() && onchain_nonce > entry.nonce`) fails closed WITHOUT binding
    ///   the unbound claim (preventing stranded credit!). Only after confirming `receipt.is_none()`
    ///   and `onchain_nonce <= entry.nonce` (and re-checking live expiry + no custody hold),
    ///   passing `recovery_bundle = Some(&bundle)` loads all `0..total_bundle_txs` `raw_eip2718`
    ///   rows from `ExecutionJournal`, atomically authenticates & binds ALL unbound persisted
    ///   claims in ONE `redb` write transaction via
    ///   [`CrossChainSagaStore::bind_persisted_claims_envelopes_for_recovery_atomic`], and submits
    ///   cleanly (failing closed if `recovery_bundle` is `None` or fails authentication!).
    /// - Onchain receipt is absent and `onchain_nonce <= entry.nonce`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] if the entry is missing, legacy/unbackfilled, not
    /// `ReservedPendingBroadcast`, expired, held/revoked/unbound in `saga_store`, already
    /// mined/consumed, or RPC submission fails.
    pub async fn resume_pending_broadcast(
        &self,
        execution_id: ExecutionId,
        tx_index: u32,
        saga_store: Option<&CrossChainSagaStore>,
        recovery_bundle: Option<&LoweredBundle>,
        caller_now_unix_secs: u64,
    ) -> Result<BroadcastedTx, ExecError> {
        let Some(entry) = self.journal.load_entry(execution_id, tx_index)? else {
            return Err(ExecError::JournalTransitionError {
                execution_id,
                tx_index,
                detail: Cow::Borrowed("cannot resume missing journal entry"),
            });
        };
        validate_resumable_entry(&entry)?;

        // Read-only pre-RPC deadline & live-claim verification (ZERO CrossChainSagaStore writes!).
        let pre_now = self.effective_now_unix_secs(caller_now_unix_secs)?;
        verify_entry_deadlines(&entry, pre_now)?;
        verify_persisted_claims_live(
            execution_id,
            entry.wave,
            &entry.required_boundaries,
            &entry.boundary_claim_refs,
            saga_store,
            pre_now,
            ClaimBindingCheck::AllowUnbound,
        )?;

        // R6-M1: Check onchain receipt across EVERY submitted attempt hash AND sender nonce BEFORE
        // binding any unbound persisted claim so a nonce already consumed during the outage fails
        // closed WITHOUT stranding credit!
        let rpc_client = self.tx_client_for(entry.chain)?;
        self.ensure_no_attempt_has_receipt(&entry).await?;
        let onchain_nonce = self.ensure_nonce_unconsumed(&entry).await?;

        // Re-verify persisted deadlines, atomically bind any unbound recovery claims across ALL
        // required boundaries (`R6-M1` / `R6-M2`), and confirm live bound claims IMMEDIATELY BEFORE send!
        let send_now = self.effective_now_unix_secs(caller_now_unix_secs)?;
        verify_entry_deadlines(&entry, send_now)?;
        self.bind_unbound_claims_for_recovery(
            execution_id,
            &entry,
            saga_store,
            recovery_bundle,
            onchain_nonce,
            send_now,
        )?;
        let binding_check = ClaimBindingCheck::RequireBoundTx {
            tx_index,
            expected_tx_hash: entry.raw_tx_digest,
        };
        verify_persisted_claims_live(
            execution_id,
            entry.wave,
            &entry.required_boundaries,
            &entry.boundary_claim_refs,
            saga_store,
            send_now,
            binding_check,
        )?;

        let raw_bytes = Bytes::from(entry.raw_eip2718);
        let rpc_tx_hash = send_raw_tx_and_verify_hash(
            rpc_client,
            entry.chain,
            tx_index,
            &raw_bytes,
            entry.raw_tx_digest,
        )
        .await?;
        let _updated =
            self.journal
                .mark_broadcasted(execution_id, tx_index, rpc_tx_hash, send_now)?;

        Ok(BroadcastedTx {
            tx_index,
            nonce: entry.nonce,
            tx_hash: rpc_tx_hash,
            tx_envelope_hash: entry.tx_envelope_hash,
            raw_eip2718: raw_bytes,
        })
    }

    /// Re-broadcasts a `Reorged` or mempool-dropped `Broadcasted` journal entry after verifying
    /// that NONE of its submitted attempt hashes has a canonical receipt, `onchain_nonce <= nonce`,
    /// deadlines are live, and Wave 1+ bound saga claims are still active.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] if the entry is missing, not `Reorged`/`Broadcasted`, expired,
    /// already mined/consumed, fails live claim checks, or RPC submission fails.
    pub async fn rebroadcast_unconfirmed_entry(
        &self,
        execution_id: ExecutionId,
        tx_index: u32,
        saga_store: Option<&CrossChainSagaStore>,
        caller_now_unix_secs: u64,
    ) -> Result<BroadcastedTx, ExecError> {
        let Some(entry) = self.journal.load_entry(execution_id, tx_index)? else {
            return Err(ExecError::JournalTransitionError {
                execution_id,
                tx_index,
                detail: Cow::Borrowed("cannot rebroadcast missing journal entry"),
            });
        };
        if !matches!(
            entry.state,
            TxJournalState::Broadcasted { .. } | TxJournalState::Reorged { .. }
        ) {
            return Err(ExecError::JournalTransitionError {
                execution_id,
                tx_index,
                detail: Cow::Borrowed(
                    "rebroadcast_unconfirmed_entry requires Broadcasted or Reorged state",
                ),
            });
        }
        validate_entry_recovery_metadata(&entry)?;
        let pre_now = self.effective_now_unix_secs(caller_now_unix_secs)?;
        verify_entry_deadlines(&entry, pre_now)?;
        let rpc_client = self.tx_client_for(entry.chain)?;
        self.ensure_no_attempt_has_receipt(&entry).await?;
        let _onchain_nonce = self.ensure_nonce_unconsumed(&entry).await?;

        let send_now = self.effective_now_unix_secs(caller_now_unix_secs)?;
        verify_entry_deadlines(&entry, send_now)?;
        verify_persisted_claims_live(
            execution_id,
            entry.wave,
            &entry.required_boundaries,
            &entry.boundary_claim_refs,
            saga_store,
            send_now,
            ClaimBindingCheck::RequireBoundTx {
                tx_index,
                expected_tx_hash: entry.raw_tx_digest,
            },
        )?;
        let raw_bytes = Bytes::from(entry.raw_eip2718);
        let rpc_tx_hash = send_raw_tx_and_verify_hash(
            rpc_client,
            entry.chain,
            tx_index,
            &raw_bytes,
            entry.raw_tx_digest,
        )
        .await?;
        let _updated =
            self.journal
                .mark_broadcasted(execution_id, tx_index, rpc_tx_hash, send_now)?;
        Ok(BroadcastedTx {
            tx_index,
            nonce: entry.nonce,
            tx_hash: rpc_tx_hash,
            tx_envelope_hash: entry.tx_envelope_hash,
            raw_eip2718: raw_bytes,
        })
    }

    /// Re-prices an unconfirmed (`ReservedPendingBroadcast` | `Broadcasted` | `Reorged`) bundle
    /// journal entry at the exact same `(chain, sender, nonce)` with a fee-bumped signed EIP-1559
    /// transaction carrying the EXACT approved `(to, value, input, gas_limit)` payload.
    ///
    /// Strictly enforces BEFORE any journal mutation or RPC send:
    /// - Entry is a pending bundle row (`entry.executable.is_none()` — executable rows MUST go
    ///   through [`Self::submit_replacement`] with a verified [`ReplacementAuthorization`]).
    /// - Replacement decodes as a valid EIP-1559 tx for `(chain, sender, nonce)` with empty
    ///   access list, `maxPriorityFeePerGas <= maxFeePerGas`, and identical `(to, value, input,
    ///   gas_limit)` matching both the journaled approved bytes AND `entry.tx_envelope_hash`
    ///   (changed payloads/cancels are forbidden here and MUST use the separately authorized
    ///   cancel path!).
    /// - Replacement fees fit within `min(entry.approved_fee_ceiling, fee_ceiling)` (failing closed
    ///   if `entry.approved_fee_ceiling` is absent on a legacy row) and bump BOTH `maxFeePerGas`
    ///   and `maxPriorityFeePerGas` by `>= 12.5%` (non-self-replacement).
    /// - Live [`BroadcastClock`] is strictly `< bundle_expires_at_unix_secs` and
    ///   `< approval_expires_at_unix_secs`, and Wave 1+ persisted saga claims are verified live,
    ///   authenticated against `bundle` (`Some` mandatory for Wave 1+!), and atomically extended
    ///   with the replacement tx hash alongside the original bound hash.
    /// - Neither the current attempt nor any prior superseded attempt has a canonical receipt,
    ///   and `onchain_nonce <= entry.nonce`.
    /// - Stages BOTH the superseded attempt and the signed replacement in a recoverable
    ///   `ReservedPendingBroadcast` state BEFORE binding Wave 1+ claims and calling
    ///   `eth_sendRawTransaction` (retaining the `Active` nonce lease until canonical
    ///   reconciliation/inclusion!), then marks `Broadcasted` only after RPC acceptance.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] if the entry cannot be repriced, lacks a persisted
    /// `approved_fee_ceiling`, the replacement alters any approved payload field, exceeds the
    /// effective fee ceiling, fails fee-bump/expiry/Wave 1+ checks, any prior attempt already
    /// landed onchain, or RPC broadcast fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit typed replacement parameters including Wave 1+ saga store and sealed bundle"
    )]
    pub async fn replace_unconfirmed_entry(
        &self,
        execution_id: ExecutionId,
        tx_index: u32,
        replacement_raw_eip2718: Bytes,
        fee_ceiling: &FeeCeiling,
        saga_store: Option<&CrossChainSagaStore>,
        bundle: Option<&LoweredBundle>,
        caller_now_unix_secs: u64,
    ) -> Result<BroadcastedTx, ExecError> {
        let Some(entry) = self.journal.load_entry(execution_id, tx_index)? else {
            return Err(ExecError::JournalTransitionError {
                execution_id,
                tx_index,
                detail: Cow::Borrowed("cannot replace missing journal entry"),
            });
        };
        let replacement =
            verify_bundle_reprice_envelope(&entry, replacement_raw_eip2718, fee_ceiling)?;
        let is_post_async = entry.wave > 0 || !entry.required_boundaries.is_empty();
        if is_post_async {
            validate_wave1_replacement_bundle(&entry, bundle)?;
        }

        let pre_bind_check = if entry.state == TxJournalState::ReservedPendingBroadcast
            && !entry.superseded_attempts.is_empty()
        {
            // Crash-recovery path: a prior `replace_unconfirmed_entry` staged the fee bump in the
            // journal (`ReservedPendingBroadcast`) before crashing prior to binding the new hash
            // on `CrossChainSagaStore`. Accept the claim as pre-authenticated while one of its
            // superseded attempts is already bound, then atomically bind the new hash below.
            ClaimBindingCheck::RequireBoundTxOrSuperseded {
                tx_index,
                expected_tx_hash: entry.raw_tx_digest,
                superseded_attempts: &entry.superseded_attempts,
            }
        } else {
            ClaimBindingCheck::RequireBoundTx {
                tx_index,
                expected_tx_hash: entry.raw_tx_digest,
            }
        };

        let pre_now = self.effective_now_unix_secs(caller_now_unix_secs)?;
        verify_entry_deadlines(&entry, pre_now)?;
        verify_persisted_claims_live(
            execution_id,
            entry.wave,
            &entry.required_boundaries,
            &entry.boundary_claim_refs,
            saga_store,
            pre_now,
            pre_bind_check,
        )?;

        let rpc_client = self.tx_client_for(entry.chain)?;
        self.ensure_no_attempt_has_receipt(&entry).await?;
        let _onchain_nonce = self.ensure_nonce_unconsumed(&entry).await?;

        let send_now = self.effective_now_unix_secs(caller_now_unix_secs)?;
        verify_entry_deadlines(&entry, send_now)?;
        verify_persisted_claims_live(
            execution_id,
            entry.wave,
            &entry.required_boundaries,
            &entry.boundary_claim_refs,
            saga_store,
            send_now,
            pre_bind_check,
        )?;

        let _staged = self.journal.stage_bundle_replacement(
            execution_id,
            tx_index,
            &replacement,
            send_now,
        )?;
        if is_post_async {
            bind_fee_bump_replacement_on_claims(
                &entry,
                saga_store,
                bundle,
                tx_index,
                replacement.raw_eip2718().as_ref(),
                send_now,
            )?;
        }
        verify_persisted_claims_live(
            execution_id,
            entry.wave,
            &entry.required_boundaries,
            &entry.boundary_claim_refs,
            saga_store,
            send_now,
            ClaimBindingCheck::RequireBoundTx {
                tx_index,
                expected_tx_hash: replacement.tx_hash(),
            },
        )?;
        let rpc_tx_hash = send_raw_tx_and_verify_hash(
            rpc_client,
            entry.chain,
            tx_index,
            replacement.raw_eip2718(),
            replacement.tx_hash(),
        )
        .await?;
        let _updated =
            self.journal
                .mark_broadcasted(execution_id, tx_index, rpc_tx_hash, send_now)?;
        Ok(BroadcastedTx {
            tx_index,
            nonce: entry.nonce,
            tx_hash: rpc_tx_hash,
            tx_envelope_hash: entry.tx_envelope_hash,
            raw_eip2718: replacement.raw_eip2718().slice(..),
        })
    }

    async fn first_canonical_attempt_receipt(
        &self,
        entry: &JournalEntry,
    ) -> Result<Option<(B256, CanonicalReceipt)>, RpcError> {
        let has_superseded = !entry.superseded_attempts.is_empty()
            || entry
                .executable
                .as_ref()
                .is_some_and(|record| !record.superseded.is_empty());
        if has_superseded {
            let hashes: Vec<B256> = attempt_hashes(entry).collect();
            self.erpc
                .get_first_canonical_receipt_in_order(entry.chain, &hashes)
                .await
        } else {
            self.erpc
                .get_first_canonical_receipt_in_order(entry.chain, &[entry.raw_tx_digest])
                .await
        }
    }

    async fn ensure_no_attempt_has_receipt(&self, entry: &JournalEntry) -> Result<(), ExecError> {
        let maybe_receipt = self.first_canonical_attempt_receipt(entry).await?;
        if maybe_receipt.is_some() {
            return Err(ExecError::JournalTransitionError {
                execution_id: entry.execution_id,
                tx_index: entry.tx_index,
                detail: Cow::Borrowed(
                    "transaction already has an onchain receipt; reconcile instead of resuming",
                ),
            });
        }
        Ok(())
    }

    async fn ensure_nonce_unconsumed(&self, entry: &JournalEntry) -> Result<u64, ExecError> {
        let latest_header = self
            .erpc
            .fetch_snapshot_header(entry.chain, BlockNumberOrTag::Latest)
            .await?;
        let onchain_nonce = self
            .erpc
            .get_transaction_count_pinned(&latest_header, entry.sender)
            .await?;
        if onchain_nonce > entry.nonce {
            return Err(ExecError::JournalTransitionError {
                execution_id: entry.execution_id,
                tx_index: entry.tx_index,
                detail: Cow::Borrowed(
                    "sender onchain nonce already surpassed leased nonce; reconcile instead of resuming",
                ),
            });
        }
        Ok(onchain_nonce)
    }

    fn bind_unbound_claims_for_recovery(
        &self,
        execution_id: ExecutionId,
        entry: &JournalEntry,
        saga_store: Option<&CrossChainSagaStore>,
        recovery_bundle: Option<&LoweredBundle>,
        onchain_nonce: u64,
        now_unix_secs: u64,
    ) -> Result<(), ExecError> {
        if entry.wave == 0
            && entry.required_boundaries.is_empty()
            && entry.boundary_claim_refs.is_empty()
        {
            return Ok(());
        }
        let batch = collect_recovery_claim_batch(execution_id, entry, saga_store, now_unix_secs)?;
        if !batch.has_unbound && !batch.has_unbound_replacement {
            return Ok(());
        }
        let first_b = batch
            .all_claims
            .first()
            .map_or(BoundaryId(0), |c| c.boundary);
        let Some(bundle) = recovery_bundle else {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: first_b,
                detail: Cow::Borrowed(
                    "Wave 1+ submission claim is unbound after crash; supply recovery_bundle to authenticate and bind persisted envelopes",
                ),
            });
        };
        if batch.has_unbound {
            let all_entries = self.journal.load_entries_for_execution(execution_id)?;
            let all_raw_txs =
                collect_recovery_bundle_raw_txs(execution_id, entry, onchain_nonce, all_entries)?;
            // Pass ALL required boundaries (BOTH already-bound AND unbound!) into the single atomic
            // redb write transaction so any already-bound claim mismatch aborts BEFORE any unbound
            // boundary is mutated!
            let batch_refs: Vec<(B256, B256)> = batch
                .all_claims
                .iter()
                .map(|target| (target.saga, target.claim))
                .collect();
            batch
                .store
                .bind_persisted_claims_envelopes_for_recovery_atomic(
                    &batch_refs,
                    bundle,
                    &all_raw_txs,
                    now_unix_secs,
                )
                .map_err(|_| ExecError::InvalidBoundaryReservation {
                    boundary_id: first_b,
                    detail: Cow::Borrowed(
                        "atomic recovery envelope authentication and binding failed against persisted submission claims",
                    ),
                })?;
        }
        if batch.has_unbound_replacement {
            // Reconcile a crash that occurred right between `journal.stage_bundle_replacement` and
            // `saga_store.bind_fee_bump_replacement_atomic`: authenticate the staged replacement
            // against `bundle`, persisted `approved_fee_ceiling`, and the superseded attempt fees,
            // then atomically bind the replacement tx hash across all required claims.
            validate_wave1_replacement_bundle(entry, Some(bundle))?;
            verify_staged_replacement_envelope_for_recovery(entry)?;
            bind_fee_bump_replacement_on_claims(
                entry,
                Some(batch.store),
                Some(bundle),
                entry.tx_index,
                &entry.raw_eip2718,
                now_unix_secs,
            )?;
        }
        Ok(())
    }

    /// Journal-backed, multi-envelope destination settlement verifier (`R2-M1`, `M2`, `R3-M1`).
    ///
    /// Loads ALL journal entries for `execution_id` (`0..total_bundle_txs`), verifies EVERY
    /// envelope was journaled under a persisted [`crate::PersistedBoundaryClaimRef`] for `saga_id`,
    /// probes ALL store-authoritative bound transaction hashes ONCE via
    /// [`CrossChainSagaStore::probe_post_async_settlement_receipts`] (2 batched RPC roundtrips
    /// total instead of `6N` serial receipt fetches!), atomically commits all newly confirmed
    /// journal entries in ONE `Durability::Immediate` transaction via
    /// [`ExecutionJournal::mark_confirmed_batch`], requires every envelope to be canonically
    /// confirmed with `evm_succeeded == true`, and atomically settles via
    /// [`CrossChainSagaStore::commit_probed_post_async_settled`] (deriving the settled spend
    /// strictly from the store's active `PostAsyncApprovalRecord`, NEVER from a caller parameter!).
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] if ANY envelope in the bundle is missing, pending, reverted, reorged,
    /// unbound to `saga_id`, or rejected by `saga_store`.
    pub async fn verify_and_settle_post_async_saga(
        &self,
        saga_store: &CrossChainSagaStore,
        saga_id: B256,
        execution_id: ExecutionId,
        now_unix_secs: u64,
    ) -> Result<SagaRecord, ExecError> {
        let entries = self.journal.load_entries_for_execution(execution_id)?;
        let Some(first) = entries.first() else {
            return Err(ExecError::JournalTransitionError {
                execution_id,
                tx_index: 0,
                detail: Cow::Borrowed("no journal entries found for destination execution_id"),
            });
        };
        let total_txs = first.total_bundle_txs;
        let expected_len = usize::try_from(total_txs).unwrap_or(0);
        if total_txs == 0 || entries.len() != expected_len {
            return Err(ExecError::JournalTransitionError {
                execution_id,
                tx_index: 0,
                detail: Cow::Borrowed(
                    "destination bundle incomplete in ExecutionJournal; all envelopes must be journaled and confirmed before settlement",
                ),
            });
        }

        let claim_id =
            extract_consistent_saga_claim_id(execution_id, saga_id, total_txs, &entries)?;
        let probe = saga_store
            .probe_post_async_settlement_receipts(saga_id, claim_id, &self.erpc)
            .await?;

        self.reconcile_entries_for_post_async_settlement(
            execution_id,
            &probe,
            entries,
            now_unix_secs,
        )
        .await?;

        let settled = saga_store.commit_probed_post_async_settled(probe, now_unix_secs)?;
        Ok(settled)
    }

    async fn reconcile_entries_for_post_async_settlement(
        &self,
        execution_id: ExecutionId,
        probe: &PostAsyncReceiptProbe,
        entries: Vec<JournalEntry>,
        now_unix_secs: u64,
    ) -> Result<(), ExecError> {
        let dst_chain = probe.dst_chain();
        let (fallback_headers, extra_receipts) = self
            .fetch_post_async_fallback_data(execution_id, probe, &entries)
            .await?;

        let mut reorgs_to_commit: Vec<(ExecutionId, u32, B256, u64)> = Vec::new();
        let mut confirmations_to_commit: Vec<(ExecutionId, u32, TxConfirmation)> = Vec::new();
        let mut statuses: Vec<(u32, PostAsyncEntryCheck)> = Vec::with_capacity(entries.len());

        for entry in &entries {
            let tx_index = entry.tx_index;
            let check = classify_post_async_entry(
                execution_id,
                dst_chain,
                probe,
                &fallback_headers,
                &extra_receipts,
                entry,
                now_unix_secs,
                &mut reorgs_to_commit,
                &mut confirmations_to_commit,
            )?;
            statuses.push((tx_index, check));
        }

        if !reorgs_to_commit.is_empty() {
            let _ = self.journal.mark_reorged_batch(reorgs_to_commit)?;
        }
        if !confirmations_to_commit.is_empty() {
            let _ = self.journal.mark_confirmed_batch(confirmations_to_commit)?;
        }

        for (tx_index, check) in statuses {
            match check {
                PostAsyncEntryCheck::ConfirmedSucceeded => {}
                PostAsyncEntryCheck::Reverted => {
                    return Err(ExecError::JournalTransitionError {
                        execution_id,
                        tx_index,
                        detail: Cow::Borrowed(
                            "destination envelope reverted onchain (status == 0); cannot settle saga",
                        ),
                    });
                }
                PostAsyncEntryCheck::NotConfirmed => {
                    return Err(ExecError::JournalTransitionError {
                        execution_id,
                        tx_index,
                        detail: Cow::Borrowed(
                            "destination envelope not canonically confirmed; cannot settle saga",
                        ),
                    });
                }
            }
        }
        Ok(())
    }

    async fn fetch_post_async_fallback_data(
        &self,
        execution_id: ExecutionId,
        probe: &PostAsyncReceiptProbe,
        entries: &[JournalEntry],
    ) -> Result<
        (
            BTreeMap<u64, hpm_rpc::SnapshotHeader>,
            BTreeMap<B256, Option<CanonicalReceipt>>,
        ),
        ExecError,
    > {
        let dst_chain = probe.dst_chain();
        let mut fallback_confirmed_blocks: Vec<u64> = Vec::new();
        let mut unqueried_attempts: Vec<B256> = Vec::new();

        for entry in entries {
            if entry.chain != dst_chain {
                return Err(ExecError::JournalTransitionError {
                    execution_id,
                    tx_index: entry.tx_index,
                    detail: Cow::Borrowed(
                        "journaled destination entry chain disagrees with saga dst_chain",
                    ),
                });
            }
            match entry.state {
                TxJournalState::Confirmed {
                    tx_hash,
                    block_number,
                    ..
                } if probe.receipt(tx_hash).is_none() => {
                    fallback_confirmed_blocks.push(block_number);
                }
                TxJournalState::ReservedPendingBroadcast
                | TxJournalState::Broadcasted { .. }
                | TxJournalState::Reorged { .. } => {
                    for tx_hash in attempt_hashes(entry) {
                        if !probe.was_queried(tx_hash) {
                            unqueried_attempts.push(tx_hash);
                        }
                    }
                }
                TxJournalState::Confirmed { .. } | TxJournalState::Replaced { .. } => {}
            }
        }

        if fallback_confirmed_blocks.is_empty() && unqueried_attempts.is_empty() {
            return Ok((BTreeMap::new(), BTreeMap::new()));
        }

        let headers_fut = async {
            if fallback_confirmed_blocks.is_empty() {
                Ok(BTreeMap::new())
            } else {
                self.erpc
                    .fetch_headers_by_number_batch(dst_chain, &fallback_confirmed_blocks)
                    .await
            }
        };
        let extra_fut = async {
            if unqueried_attempts.is_empty() {
                Ok(BTreeMap::new())
            } else {
                self.erpc
                    .get_receipts_canonical_batch(dst_chain, &unqueried_attempts)
                    .await
            }
        };
        let (h_res, r_res) = tokio::join!(headers_fut, extra_fut);
        let headers = h_res?;
        let receipts = map_batch_receipt_error_slice(r_res, dst_chain, entries)?;
        Ok((headers, receipts))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "staged atomic journal-before-broadcast, claim binding, ordered JSON-RPC batch send, and partial-failure journal commit"
    )]
    async fn verify_journal_and_submit_raw(
        &self,
        auth: &BroadcastAuthorization<'_>,
        ticket: &VerifiedExecutionTicket,
        envelopes: EnvelopeVerificationInput<'_>,
        approved_fee_ceiling: FeeCeiling,
    ) -> Result<BroadcastReceipt, ExecError> {
        let fees = Eip1559FeeParams {
            max_fee_per_gas: auth.bundle.max_fee_per_gas,
            max_priority_fee_per_gas: auth.bundle.max_priority_fee_per_gas,
            gas_limit: auth.bundle.gas_limit,
        };
        let verified_envelopes = verify_envelopes_for_broadcast(auth, ticket, envelopes, fees)?;

        // Phase 1.5 (`R4-M1`): Atomically journal ALL `0..N` signed envelopes (`redb` Immediate
        // durability) BEFORE binding any Wave 1+ submission claim and BEFORE sending tx #0 to RPC!
        // Eliminates the crash window where a claim is bound in `CrossChainSagaStore` while
        // `ExecutionJournal` has zero rows to resume.
        let pre_journal_now = self.effective_now_unix_secs(auth.now_unix_secs)?;
        ticket.verify_not_expired(pre_journal_now)?;
        verify_persisted_claims_live(
            ticket.execution_id(),
            ticket.wave(),
            &auth.bundle.required_boundaries,
            ticket.boundary_claim_refs(),
            auth.saga_store,
            pre_journal_now,
            ClaimBindingCheck::AllowUnbound,
        )?;
        let need_claim_bind =
            auth.saga_store.is_some() && !auth.bundle.required_boundaries.is_empty();
        let mut reservations = Vec::with_capacity(verified_envelopes.len());
        let mut raw_vecs = if need_claim_bind {
            Vec::with_capacity(verified_envelopes.len())
        } else {
            Vec::new()
        };
        let mut prepared = Vec::with_capacity(verified_envelopes.len());
        for (idx, (sealed, (raw_bytes, expected_tx_hash))) in auth
            .bundle
            .transactions
            .iter()
            .zip(verified_envelopes.iter().copied())
            .enumerate()
        {
            let tx_index = u32::try_from(idx).map_err(|_| {
                ExecError::IrValidation(hpm_execution_ir::IrError::CapacityExceeded)
            })?;
            let tx_envelope_hash = sealed.tx_digest(ticket.chain(), ticket.sender());
            reservations.push(SealedTxReservation {
                tx_index,
                nonce: sealed.nonce,
                tx_envelope_hash,
                raw_tx_digest: expected_tx_hash,
                raw_eip2718: raw_bytes.to_vec(),
                fees,
                approved_fee_ceiling,
                now_unix_secs: pre_journal_now,
            });
            if need_claim_bind {
                raw_vecs.push(raw_bytes.to_vec());
            }
            prepared.push(PreparedBatchTx {
                tx_index,
                nonce: sealed.nonce,
                tx_envelope_hash,
                raw_bytes,
                expected_tx_hash,
            });
        }
        let _leases = self
            .journal
            .reserve_bundle_nonces_and_journal_txs(ticket, reservations)?;

        // Phase 2 (`R4-M1`, `R6-M2`): Cryptographically authenticate & bind ALL `0..N` signed
        // envelopes onto EVERY required Wave 1+ submission claim in ONE atomic `redb` write
        // transaction AFTER all `0..N` journal rows are durably committed!
        if let Some(saga_store) = auth.saga_store
            && !auth.bundle.required_boundaries.is_empty()
        {
            let bind_now = self.effective_now_unix_secs(auth.now_unix_secs)?;
            ticket.verify_not_expired(bind_now)?;
            bind_required_claims_atomic(saga_store, auth, &raw_vecs, bind_now)?;
        }

        let rpc_client = self.tx_client_for(ticket.chain())?;

        // Phase 3: Live-clock deadline (with near-expiry safety margin), read-only batch
        // capability detection (zero retries on `eth_sendRawTransaction`!), live-bound-claim
        // check -> ordered JSON-RPC batch (or singleton fallback on non-batch gateways) -> single
        // atomic `mark_broadcasted_batch` fsync (including partial-failure persistence).
        let mut broadcasted = Vec::with_capacity(prepared.len());
        let mut succeeded_marks: Vec<(u32, B256)> = Vec::with_capacity(prepared.len());
        let mut last_send_now = pre_journal_now;
        let effective_deadline = ticket.effective_approval_expires_at();
        let mut cursor: usize = 0;

        while cursor < prepared.len() {
            let mut pre_send_now = match self.effective_now_unix_secs(auth.now_unix_secs) {
                Ok(ts) => ts,
                Err(err) => {
                    self.flush_partial_broadcasted_marks(
                        ticket.execution_id(),
                        &succeeded_marks,
                        last_send_now,
                    )?;
                    return Err(err);
                }
            };
            if let Err(err) = ticket.verify_not_expired(pre_send_now) {
                self.flush_partial_broadcasted_marks(
                    ticket.execution_id(),
                    &succeeded_marks,
                    last_send_now,
                )?;
                return Err(err);
            }

            let remaining = prepared.len().saturating_sub(cursor);
            let want_batch = remaining > 1
                && self.max_send_batch_size > 1
                && effective_deadline.saturating_sub(pre_send_now)
                    > BATCH_DEADLINE_SAFETY_MARGIN_SECS;
            let chunk_limit = if want_batch {
                let (support, probed) = match self
                    .resolve_batch_support(
                        ticket.chain(),
                        prepared.get(cursor).map_or(0, |tx| tx.tx_index),
                    )
                    .await
                {
                    Ok(res) => res,
                    Err(err) => {
                        self.flush_partial_broadcasted_marks(
                            ticket.execution_id(),
                            &succeeded_marks,
                            last_send_now,
                        )?;
                        return Err(err);
                    }
                };
                if probed {
                    // Re-check live clock after a cold read-only capability probe (`M1`),
                    // whether the gateway proved batch-capable or fell back to singletons.
                    pre_send_now = match self.effective_now_unix_secs(auth.now_unix_secs) {
                        Ok(ts) => ts,
                        Err(err) => {
                            self.flush_partial_broadcasted_marks(
                                ticket.execution_id(),
                                &succeeded_marks,
                                last_send_now,
                            )?;
                            return Err(err);
                        }
                    };
                    if let Err(err) = ticket.verify_not_expired(pre_send_now) {
                        self.flush_partial_broadcasted_marks(
                            ticket.execution_id(),
                            &succeeded_marks,
                            last_send_now,
                        )?;
                        return Err(err);
                    }
                }
                match support {
                    BatchSupport::Supported
                        if effective_deadline.saturating_sub(pre_send_now)
                            > BATCH_DEADLINE_SAFETY_MARGIN_SECS =>
                    {
                        self.max_send_batch_size.max(1)
                    }
                    BatchSupport::Supported | BatchSupport::Unsupported => 1,
                }
            } else {
                1
            };
            let chunk_end = cursor.saturating_add(chunk_limit).min(prepared.len());
            let Some(chunk) = prepared.get(cursor..chunk_end) else {
                break;
            };

            let chunk_claim_pairs: Vec<(u32, B256)> = chunk
                .iter()
                .map(|tx| (tx.tx_index, tx.expected_tx_hash))
                .collect();
            if let Err(err) = verify_persisted_claims_live(
                ticket.execution_id(),
                ticket.wave(),
                &auth.bundle.required_boundaries,
                ticket.boundary_claim_refs(),
                auth.saga_store,
                pre_send_now,
                ClaimBindingCheck::RequireBoundTxs(&chunk_claim_pairs),
            ) {
                self.flush_partial_broadcasted_marks(
                    ticket.execution_id(),
                    &succeeded_marks,
                    last_send_now,
                )?;
                return Err(err);
            }

            last_send_now = pre_send_now;

            if let [single] = chunk {
                tracing::info!(
                    execution_id = %ticket.execution_id(),
                    tx_index = single.tx_index,
                    chain = %ticket.chain(),
                    sender = %ticket.sender(),
                    nonce = single.nonce,
                    tx_hash = %single.expected_tx_hash,
                    "journaled ReservedPendingBroadcast; submitting eth_sendRawTransaction"
                );
                match send_raw_tx_and_verify_hash(
                    rpc_client,
                    ticket.chain(),
                    single.tx_index,
                    single.raw_bytes,
                    single.expected_tx_hash,
                )
                .await
                {
                    Ok(rpc_tx_hash) => {
                        succeeded_marks.push((single.tx_index, rpc_tx_hash));
                        broadcasted.push(BroadcastedTx {
                            tx_index: single.tx_index,
                            nonce: single.nonce,
                            tx_hash: rpc_tx_hash,
                            tx_envelope_hash: single.tx_envelope_hash,
                            raw_eip2718: single.raw_bytes.slice(..),
                        });
                    }
                    Err(err) => {
                        self.flush_partial_broadcasted_marks(
                            ticket.execution_id(),
                            &succeeded_marks,
                            pre_send_now,
                        )?;
                        return Err(err);
                    }
                }
            } else {
                let first_idx = chunk.first().map_or(0, |tx| tx.tx_index);
                let last_idx = chunk.last().map_or(first_idx, |tx| tx.tx_index);
                tracing::info!(
                    execution_id = %ticket.execution_id(),
                    tx_index_start = first_idx,
                    tx_index_end = last_idx,
                    batch_len = chunk.len(),
                    chain = %ticket.chain(),
                    sender = %ticket.sender(),
                    "journaled ReservedPendingBroadcast; submitting ordered eth_sendRawTransaction batch"
                );
                let per_tx_results =
                    match send_raw_txs_batch_and_verify_hashes(rpc_client, ticket.chain(), chunk)
                        .await
                    {
                        Ok(results) => results,
                        Err(err) => {
                            self.flush_partial_broadcasted_marks(
                                ticket.execution_id(),
                                &succeeded_marks,
                                pre_send_now,
                            )?;
                            return Err(err);
                        }
                    };
                let mut first_error: Option<ExecError> = None;
                for (tx, outcome) in chunk.iter().zip(per_tx_results) {
                    match outcome {
                        Ok(rpc_tx_hash) => {
                            succeeded_marks.push((tx.tx_index, rpc_tx_hash));
                            broadcasted.push(BroadcastedTx {
                                tx_index: tx.tx_index,
                                nonce: tx.nonce,
                                tx_hash: rpc_tx_hash,
                                tx_envelope_hash: tx.tx_envelope_hash,
                                raw_eip2718: tx.raw_bytes.slice(..),
                            });
                        }
                        Err(err) => {
                            if first_error.is_none() {
                                first_error = Some(err);
                            }
                        }
                    }
                }
                if let Some(err) = first_error {
                    self.flush_partial_broadcasted_marks(
                        ticket.execution_id(),
                        &succeeded_marks,
                        pre_send_now,
                    )?;
                    return Err(err);
                }
            }

            cursor = chunk_end;
        }

        self.flush_partial_broadcasted_marks(
            ticket.execution_id(),
            &succeeded_marks,
            last_send_now,
        )?;

        Ok(BroadcastReceipt {
            execution_id: ticket.execution_id(),
            approval_digest: ticket.approval_digest(),
            chain: ticket.chain(),
            sender: ticket.sender(),
            transactions: broadcasted,
        })
    }

    fn flush_partial_broadcasted_marks(
        &self,
        execution_id: ExecutionId,
        succeeded_marks: &[(u32, B256)],
        now_unix_secs: u64,
    ) -> Result<(), ExecError> {
        if !succeeded_marks.is_empty() {
            let _ = self.journal.mark_broadcasted_batch(
                execution_id,
                succeeded_marks,
                now_unix_secs,
            )?;
        }
        Ok(())
    }

    /// Reconciles a durable journal entry against live canonical chain state via `hpm-rpc`
    /// (`eth_getTransactionReceipt`, `verify_header_canonical`, and `get_transaction_count_pinned`).
    ///
    /// Used after ambiguous RPC timeouts or process crash restarts — NEVER allocates a new nonce
    /// or re-submits blindly.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] if the journal entry does not exist or RPC queries fail.
    pub async fn reconcile_journal_entry(
        &self,
        execution_id: ExecutionId,
        tx_index: u32,
        now_unix_secs: u64,
    ) -> Result<ReconciliationOutcome, ExecError> {
        let Some(entry) = self.journal.load_entry(execution_id, tx_index)? else {
            return Err(ExecError::JournalTransitionError {
                execution_id,
                tx_index,
                detail: Cow::Borrowed("cannot reconcile missing journal entry"),
            });
        };

        if let TxJournalState::Replaced {
            replacement_tx_hash,
            ..
        } = entry.state
        {
            return Ok(ReconciliationOutcome::AlreadyReplaced {
                replacement_tx_hash,
            });
        }

        // If previously Confirmed, check whether the confirmed block hash is still canonical!
        if let TxJournalState::Confirmed {
            tx_hash,
            block_hash,
            block_number,
            execution_status,
            logs,
        } = entry.state
        {
            let live_header = self
                .erpc
                .fetch_snapshot_header(entry.chain, BlockNumberOrTag::Number(block_number))
                .await?;
            if live_header.block_hash != block_hash {
                let _ =
                    self.journal
                        .mark_reorged(execution_id, tx_index, block_hash, now_unix_secs)?;
                return Ok(ReconciliationOutcome::Reorged {
                    tx_hash,
                    evicted_block_hash: block_hash,
                });
            }
            return Ok(ReconciliationOutcome::Confirmed {
                tx_hash,
                block_hash,
                block_number,
                evm_succeeded: execution_status.is_succeeded(),
                logs,
            });
        }

        self.reconcile_unconfirmed_entry(&entry, now_unix_secs)
            .await
    }

    /// Reconciles ALL durable journal entries belonging to `execution_id` in ascending `tx_index`
    /// order using batched JSON-RPC receipt & canonicality verification (`2` RTTs total),
    /// deduplicated per-sender EIP-1898 nonce checks for pending rows, and single-fsync
    /// [`ExecutionJournal::mark_confirmed_batch`] / [`ExecutionJournal::mark_reorged_batch`]
    /// commits.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] if `execution_id` has no journal entries, any receipt fails
    /// validation, or RPC/journal calls fail.
    pub async fn reconcile_execution_batch(
        &self,
        execution_id: ExecutionId,
        now_unix_secs: u64,
    ) -> Result<Vec<(u32, ReconciliationOutcome)>, ExecError> {
        let entries = self.journal.load_entries_for_execution(execution_id)?;
        if entries.is_empty() {
            return Err(ExecError::JournalTransitionError {
                execution_id,
                tx_index: 0,
                detail: Cow::Borrowed("cannot reconcile missing journal entries for execution_id"),
            });
        }
        let mut tx_indices = Vec::with_capacity(entries.len());
        for entry in &entries {
            tx_indices.push(entry.tx_index);
        }
        let outcomes = self
            .reconcile_loaded_entries(entries, now_unix_secs)
            .await?;
        Ok(tx_indices.into_iter().zip(outcomes).collect())
    }

    /// Reconciles an arbitrary batch of `(execution_id, tx_index)` journal entries in exact input
    /// order, grouping RPC calls per chain, batching receipt/canonicality checks into 2 RTTs,
    /// fetching `Latest` and each distinct pending sender's nonce once per sender, and committing
    /// all journal confirmations/reorgs in single `Durability::Immediate` transactions.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] if any target entry is missing, any receipt fails validation, or
    /// RPC/journal calls fail.
    pub async fn reconcile_journal_entries_batch(
        &self,
        targets: &[(ExecutionId, u32)],
        now_unix_secs: u64,
    ) -> Result<Vec<ReconciliationOutcome>, ExecError> {
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        let loaded = self.journal.load_entries_batch(targets)?;
        let mut entries = Vec::with_capacity(targets.len());
        for (&(execution_id, tx_index), maybe_entry) in targets.iter().zip(loaded) {
            let Some(entry) = maybe_entry else {
                return Err(ExecError::JournalTransitionError {
                    execution_id,
                    tx_index,
                    detail: Cow::Borrowed("cannot reconcile missing journal entry"),
                });
            };
            entries.push(entry);
        }
        self.reconcile_loaded_entries(entries, now_unix_secs).await
    }

    #[expect(
        clippy::too_many_lines,
        reason = "single-chain 2-RTT batched reconciliation across confirmed headers, canonical receipts, and pinned pending nonces"
    )]
    async fn reconcile_single_chain(
        &self,
        chain: Chain,
        confirmed_rows: Vec<ConfirmedEntryRow>,
        unconfirmed_rows: Vec<(usize, JournalEntry)>,
        now_unix_secs: u64,
    ) -> Result<ChainReconcileOutput, ExecError> {
        if confirmed_rows.is_empty() && unconfirmed_rows.is_empty() {
            return Ok(ChainReconcileOutput::default());
        }

        let mut out = ChainReconcileOutput {
            resolved_outcomes: Vec::with_capacity(
                confirmed_rows.len().saturating_add(unconfirmed_rows.len()),
            ),
            reorgs_to_commit: Vec::new(),
            confirmations_to_commit: Vec::new(),
        };

        let confirmed_block_nums: Vec<u64> =
            confirmed_rows.iter().map(|row| row.block_number).collect();
        let mut attempt_tx_hashes: Vec<B256> = Vec::with_capacity(unconfirmed_rows.len());
        for (_, entry) in &unconfirmed_rows {
            attempt_tx_hashes.extend(attempt_hashes(entry));
        }

        let confirmed_headers_fut = async {
            if confirmed_block_nums.is_empty() {
                Ok(BTreeMap::new())
            } else {
                self.erpc
                    .fetch_headers_by_number_batch(chain, &confirmed_block_nums)
                    .await
            }
        };
        let receipts_fut = async {
            if attempt_tx_hashes.is_empty() {
                Ok(BTreeMap::new())
            } else {
                self.erpc
                    .get_receipts_canonical_batch(chain, &attempt_tx_hashes)
                    .await
            }
        };
        // The latest header is only needed when a row has no canonical receipt.
        // Overlap it with both required reads, but let a fully resolved batch finish
        // without waiting for a slow head. Keep the same request for pending senders.
        let required = async { tokio::join!(confirmed_headers_fut, receipts_fut) };
        let latest = self
            .erpc
            .fetch_snapshot_header(chain, BlockNumberOrTag::Latest);
        tokio::pin!(required, latest);
        let ((confirmed_headers_res, receipts_res), latest_hdr_res) = tokio::select! {
            // Give required reads first access to limited RPC permits.
            biased;
            result = &mut required => (result, None),
            header = &mut latest, if !unconfirmed_rows.is_empty() => (required.await, Some(header)),
        };

        let confirmed_headers = confirmed_headers_res?;
        for row in confirmed_rows {
            let Some(live_header) = confirmed_headers.get(&row.block_number) else {
                return Err(ExecError::Rpc(RpcError::BlockNotFound {
                    chain,
                    selector: row.block_number.to_string(),
                }));
            };
            if live_header.block_hash == row.block_hash {
                out.resolved_outcomes.push((
                    row.slot_idx,
                    ReconciliationOutcome::Confirmed {
                        tx_hash: row.tx_hash,
                        block_hash: row.block_hash,
                        block_number: row.block_number,
                        evm_succeeded: row.execution_status.is_succeeded(),
                        logs: row.logs,
                    },
                ));
            } else {
                out.reorgs_to_commit.push((
                    row.execution_id,
                    row.tx_index,
                    row.block_hash,
                    now_unix_secs,
                ));
                out.resolved_outcomes.push((
                    row.slot_idx,
                    ReconciliationOutcome::Reorged {
                        tx_hash: row.tx_hash,
                        evicted_block_hash: row.block_hash,
                    },
                ));
            }
        }

        if unconfirmed_rows.is_empty() {
            return Ok(out);
        }
        let receipts = map_batch_receipt_error_indexed(receipts_res, chain, &unconfirmed_rows)?;
        let mut pending_rows: Vec<(usize, Address, u64)> = Vec::new();
        let mut pending_senders: Vec<Address> = Vec::new();

        for (idx, entry) in unconfirmed_rows {
            let matched = attempt_hashes(&entry).find_map(|tx_hash| {
                receipts
                    .get(&tx_hash)
                    .and_then(Option::as_ref)
                    .map(|canonical| (tx_hash, canonical))
            });
            if let Some((tx_hash, canonical)) = matched {
                if canonical.receipt.from != entry.sender {
                    return Err(ExecError::SenderMismatch {
                        expected: entry.sender,
                        signer: canonical.receipt.from,
                    });
                }
                let block_hash = canonical.header.block_hash;
                let block_number = canonical.header.block_number;
                let logs = receipt_logs(&canonical.receipt, &entry, block_hash)?;
                let execution_status = if canonical.receipt.status() {
                    ReceiptExecutionStatus::Succeeded
                } else {
                    ReceiptExecutionStatus::Reverted
                };
                out.confirmations_to_commit.push((
                    idx,
                    entry.execution_id,
                    entry.tx_index,
                    TxConfirmation {
                        tx_hash,
                        block_hash,
                        block_number,
                        execution_status,
                        now_unix_secs,
                        logs,
                    },
                ));
            } else {
                pending_rows.push((idx, entry.sender, entry.nonce));
                pending_senders.push(entry.sender);
            }
        }

        if !pending_rows.is_empty() {
            let latest_header = match latest_hdr_res {
                Some(res) => res?,
                None => latest.await?,
            };
            let nonces = self
                .erpc
                .get_transaction_counts_pinned_batch(&latest_header, &pending_senders)
                .await?;
            for (idx, sender, leased_nonce) in pending_rows {
                let Some(&onchain_nonce) = nonces.get(&sender) else {
                    return Err(ExecError::Rpc(RpcError::RpcCallFailed {
                        chain,
                        method: "eth_getTransactionCount",
                        detail: format!("missing batched nonce result for sender {sender}"),
                    }));
                };
                let outcome = if onchain_nonce > leased_nonce {
                    ReconciliationOutcome::NonceConsumedByOtherTx {
                        leased_nonce,
                        onchain_nonce,
                    }
                } else {
                    ReconciliationOutcome::StillPending {
                        leased_nonce,
                        onchain_nonce,
                    }
                };
                out.resolved_outcomes.push((idx, outcome));
            }
        }

        Ok(out)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "batched multi-chain reconciliation partitioning replaced, confirmed, and pending rows across 4 concurrent chain lanes and 1-fsync redb commits"
    )]
    async fn reconcile_loaded_entries(
        &self,
        entries: Vec<JournalEntry>,
        now_unix_secs: u64,
    ) -> Result<Vec<ReconciliationOutcome>, ExecError> {
        let count = entries.len();
        let mut outcomes: Vec<Option<ReconciliationOutcome>> = (0..count).map(|_| None).collect();
        let mut confirmed_by_chain: [Vec<ConfirmedEntryRow>; CHAIN_SLOT_COUNT] =
            std::array::from_fn(|_| Vec::new());
        let mut unconfirmed_by_chain: [Vec<(usize, JournalEntry)>; CHAIN_SLOT_COUNT] =
            std::array::from_fn(|_| Vec::new());

        for (idx, entry) in entries.into_iter().enumerate() {
            let slot_idx = chain_slot(entry.chain);
            match entry.state {
                TxJournalState::Replaced {
                    replacement_tx_hash,
                    ..
                } => {
                    if let Some(slot) = outcomes.get_mut(idx) {
                        *slot = Some(ReconciliationOutcome::AlreadyReplaced {
                            replacement_tx_hash,
                        });
                    }
                }
                TxJournalState::Confirmed {
                    tx_hash,
                    block_hash,
                    block_number,
                    execution_status,
                    logs,
                } => {
                    if let Some(bucket) = confirmed_by_chain.get_mut(slot_idx) {
                        bucket.push(ConfirmedEntryRow {
                            slot_idx: idx,
                            execution_id: entry.execution_id,
                            tx_index: entry.tx_index,
                            tx_hash,
                            block_hash,
                            block_number,
                            execution_status,
                            logs,
                        });
                    }
                }
                TxJournalState::ReservedPendingBroadcast
                | TxJournalState::Broadcasted { .. }
                | TxJournalState::Reorged { .. } => {
                    if let Some(bucket) = unconfirmed_by_chain.get_mut(slot_idx) {
                        bucket.push((idx, entry));
                    }
                }
            }
        }

        let [eth_conf, base_conf, op_conf, arb_conf] = confirmed_by_chain;
        let [eth_unconf, base_unconf, op_unconf, arb_unconf] = unconfirmed_by_chain;

        let chain_results: [Result<ChainReconcileOutput, ExecError>; CHAIN_SLOT_COUNT] =
            tokio::join!(
                Box::pin(self.reconcile_single_chain(
                    Chain::EthereumMainnet,
                    eth_conf,
                    eth_unconf,
                    now_unix_secs,
                )),
                Box::pin(self.reconcile_single_chain(
                    Chain::Base,
                    base_conf,
                    base_unconf,
                    now_unix_secs,
                )),
                Box::pin(self.reconcile_single_chain(
                    Chain::Optimism,
                    op_conf,
                    op_unconf,
                    now_unix_secs,
                )),
                Box::pin(self.reconcile_single_chain(
                    Chain::ArbitrumOne,
                    arb_conf,
                    arb_unconf,
                    now_unix_secs,
                )),
            )
            .into();

        let mut reorgs_to_commit: Vec<(ExecutionId, u32, B256, u64)> = Vec::new();
        let mut confirmations_to_commit: Vec<(usize, ExecutionId, u32, TxConfirmation)> =
            Vec::new();

        // Reduce in canonical `Chain` declaration order (`EthereumMainnet < Base < Optimism <
        // ArbitrumOne`) so error precedence and commit ordering match sequential execution
        // bit-for-bit, with zero partial journal writes on any chain error.
        for chain_res in chain_results {
            let chain_out = chain_res?;
            for (idx, outcome) in chain_out.resolved_outcomes {
                if let Some(slot) = outcomes.get_mut(idx) {
                    *slot = Some(outcome);
                }
            }
            reorgs_to_commit.extend(chain_out.reorgs_to_commit);
            confirmations_to_commit.extend(chain_out.confirmations_to_commit);
        }

        if !reorgs_to_commit.is_empty() {
            let _ = self.journal.mark_reorged_batch(reorgs_to_commit)?;
        }
        if !confirmations_to_commit.is_empty() {
            let mut confirm_indices = Vec::with_capacity(confirmations_to_commit.len());
            let mut batch = Vec::with_capacity(confirmations_to_commit.len());
            for (idx, exec_id, tx_idx, confirmation) in confirmations_to_commit {
                confirm_indices.push(idx);
                batch.push((exec_id, tx_idx, confirmation));
            }
            let committed = self.journal.mark_confirmed_batch(batch)?;
            for (idx, entry) in confirm_indices.into_iter().zip(committed) {
                let TxJournalState::Confirmed {
                    tx_hash,
                    block_hash,
                    block_number,
                    execution_status,
                    logs,
                } = entry.state
                else {
                    return Err(ExecError::JournalTransitionError {
                        execution_id: entry.execution_id,
                        tx_index: entry.tx_index,
                        detail: Cow::Borrowed("mark_confirmed_batch returned an unconfirmed row"),
                    });
                };
                if let Some(slot) = outcomes.get_mut(idx) {
                    *slot = Some(ReconciliationOutcome::Confirmed {
                        tx_hash,
                        block_hash,
                        block_number,
                        evm_succeeded: execution_status.is_succeeded(),
                        logs,
                    });
                }
            }
        }

        let mut resolved = Vec::with_capacity(count);
        for outcome in outcomes {
            let Some(item) = outcome else {
                return Err(ExecError::JournalStorage(
                    "internal error: missing reconciliation outcome slot".to_owned(),
                ));
            };
            resolved.push(item);
        }
        Ok(resolved)
    }

    /// Looks for a receipt of every attempt `entry` sent (its current bytes first, then, for an
    /// executable row, the attempts they replaced, newest first), confirms the one found, and
    /// otherwise reports the account nonce.
    async fn reconcile_unconfirmed_entry(
        &self,
        entry: &JournalEntry,
        now_unix_secs: u64,
    ) -> Result<ReconciliationOutcome, ExecError> {
        let found =
            self.first_canonical_attempt_receipt(entry)
                .await
                .map_err(|error| match error {
                    RpcError::InvalidReceipt { .. } => ExecError::BroadcastFailed {
                        chain: entry.chain,
                        tx_index: entry.tx_index,
                        detail: error.to_string(),
                    },
                    _ => error.into(),
                })?;
        if let Some((tx_hash, canonical)) = found {
            return self.confirm_canonical_receipt(entry, tx_hash, &canonical, now_unix_secs);
        }

        // No receipt found — inspect canonical latest onchain nonce via EIP-1898-pinned header.
        let latest_header = self
            .erpc
            .fetch_snapshot_header(entry.chain, BlockNumberOrTag::Latest)
            .await?;
        let onchain_nonce = self
            .erpc
            .get_transaction_count_pinned(&latest_header, entry.sender)
            .await?;

        if onchain_nonce > entry.nonce {
            Ok(ReconciliationOutcome::NonceConsumedByOtherTx {
                leased_nonce: entry.nonce,
                onchain_nonce,
            })
        } else {
            Ok(ReconciliationOutcome::StillPending {
                leased_nonce: entry.nonce,
                onchain_nonce,
            })
        }
    }

    /// Verifies that a canonical `receipt` of attempt `tx_hash` matches the journaled sender and
    /// journals the confirmation with its validated logs.
    fn confirm_canonical_receipt(
        &self,
        entry: &JournalEntry,
        tx_hash: B256,
        canonical: &CanonicalReceipt,
        now_unix_secs: u64,
    ) -> Result<ReconciliationOutcome, ExecError> {
        let receipt = &canonical.receipt;
        if receipt.from != entry.sender {
            return Err(ExecError::SenderMismatch {
                expected: entry.sender,
                signer: receipt.from,
            });
        }
        let block_hash = canonical.header.block_hash;
        let block_number = canonical.header.block_number;
        let logs = receipt_logs(receipt, entry, block_hash)?;

        let execution_status = if receipt.status() {
            ReceiptExecutionStatus::Succeeded
        } else {
            ReceiptExecutionStatus::Reverted
        };
        let confirmed = self.journal.mark_confirmed(
            entry.execution_id,
            entry.tx_index,
            TxConfirmation {
                tx_hash,
                block_hash,
                block_number,
                execution_status,
                now_unix_secs,
                logs,
            },
        )?;
        let TxJournalState::Confirmed { logs, .. } = confirmed.state else {
            return Err(ExecError::JournalTransitionError {
                execution_id: entry.execution_id,
                tx_index: entry.tx_index,
                detail: Cow::Borrowed("mark_confirmed returned an unconfirmed row"),
            });
        };

        Ok(ReconciliationOutcome::Confirmed {
            tx_hash,
            block_hash,
            block_number,
            evm_succeeded: execution_status.is_succeeded(),
            logs,
        })
    }

    /// Journals and sends one executable the gate authorised (design §5.10, §8.1).
    ///
    /// `signed` must be the envelope `auth` certifies. In order: the approval must not have
    /// expired by the broadcaster's clock, which must also be within [`crate::MAX_GATE_AGE_SECS`]
    /// of the gate block's timestamp, as at the gate; one nonce lease and one
    /// `ReservedPendingBroadcast` row (`executable_id ‖ 0`) with the raw signed bytes are
    /// committed durably; the clock is checked again; the bytes are sent and the row marked
    /// `Broadcasted`. It returns as soon as
    /// the node accepts the transaction and never waits for a receipt: the runtime polls
    /// [`Self::reconcile_journal_entry`]. A crash after the reservation is recovered by
    /// [`Self::resume_pending_broadcast`] from the journaled bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::GateFailed`] (`E8102`) for an envelope the gate did not authorise or
    /// a gate that went stale, [`ExecError::ApprovalExpired`] (`E8101`) at or after the expiry,
    /// the journal's errors
    /// (`E8020`: a nonce held by another executable, a row already past its reservation) and
    /// [`ExecError::BroadcastFailed`] when the node refuses the bytes.
    pub async fn submit_executable(
        &self,
        auth: &ExecutableAuthorization,
        signed: SignedEnvelope,
    ) -> Result<SubmitOutcome, ExecError> {
        self.journal_and_send(auth.attempt(), Some(auth.gate_timestamp()), &signed)
            .await
    }

    /// Journals and sends a re-price or a cancel at an executable's nonce (design §5.10, DD-42).
    ///
    /// The executable's row keeps one lease; its signed bytes are replaced in one write
    /// transaction that keeps the replaced hash, so whichever attempt lands is reconciled. A
    /// re-price is not sent at or after the expiry; a cancel of a nonce that was only exported
    /// creates the row. A re-price never follows a cancel.
    ///
    /// # Errors
    ///
    /// As [`Self::submit_executable`], and [`ExecError::FeeBumpInsufficient`] (`E8020`) unless
    /// both fees rise by [`crate::min_replacement_fee_bump`].
    pub async fn submit_replacement(
        &self,
        auth: &ReplacementAuthorization,
        signed: SignedEnvelope,
    ) -> Result<SubmitOutcome, ExecError> {
        self.journal_and_send(auth.attempt(), None, &signed).await
    }

    /// Journals and sends `attempt` with `signed`, within its send window and, for a submit,
    /// while the clock is within [`crate::MAX_GATE_AGE_SECS`] of its gate block's timestamp
    /// `gate_timestamp`.
    async fn journal_and_send(
        &self,
        attempt: &AuthorisedAttempt,
        gate_timestamp: Option<u64>,
        signed: &SignedEnvelope,
    ) -> Result<SubmitOutcome, ExecError> {
        if signed.tx_hash() != attempt.signed_tx_hash() {
            return Err(ExecError::GateFailed {
                executable: attempt.executable(),
                reason: GateFailureReason::AuthorisedOtherBytes {
                    authorised: attempt.signed_tx_hash(),
                    presented: signed.tx_hash(),
                },
            });
        }
        let rpc_client = self.tx_client_for(attempt.chain())?;
        let reserve_now = self.within_send_window(attempt, gate_timestamp)?;
        self.journal.reserve_attempt(ExecutableReservation {
            attempt,
            signed,
            now_unix_secs: reserve_now,
            submission_rail: SubmissionRail::PublicRpc,
        })?;
        let send_now = self.within_send_window(attempt, gate_timestamp)?;
        let (execution_id, tx_index) = executable_row(attempt.executable());
        tracing::info!(
            executable = %attempt.executable(),
            step = attempt.step(),
            attempt = ?attempt.kind(),
            chain = %attempt.chain(),
            nonce = attempt.nonce(),
            tx_hash = %signed.tx_hash(),
            "journaled ReservedPendingBroadcast; submitting eth_sendRawTransaction"
        );
        let tx_hash = send_raw_tx_and_verify_hash(
            rpc_client,
            attempt.chain(),
            tx_index,
            signed.raw_eip2718(),
            signed.tx_hash(),
        )
        .await?;
        let _entry = self
            .journal
            .mark_broadcasted(execution_id, tx_index, tx_hash, send_now)?;
        Ok(SubmitOutcome {
            executable: attempt.executable(),
            step: attempt.step(),
            attempt: attempt.kind(),
            chain: attempt.chain(),
            sender: attempt.sender(),
            nonce: attempt.nonce(),
            tx_hash,
        })
    }

    /// The clock's time, refusing it at or after `attempt`'s send deadline (`E8101`), then more
    /// than [`crate::MAX_GATE_AGE_SECS`] from `gate_timestamp` (`E8102`).
    fn within_send_window(
        &self,
        attempt: &AuthorisedAttempt,
        gate_timestamp: Option<u64>,
    ) -> Result<u64, ExecError> {
        let now = self.clock.now_unix_secs()?;
        if let Some(expires_at_unix) = attempt.send_before()
            && now >= expires_at_unix
        {
            return Err(ExecError::ApprovalExpired {
                executable: attempt.executable(),
                expires_at_unix,
                observed_unix: now,
                witness: ExpiryWitness::LocalClock,
            });
        }
        if let Some(gate_unix) = gate_timestamp
            && now.abs_diff(gate_unix) > MAX_GATE_AGE_SECS
        {
            return Err(ExecError::GateFailed {
                executable: attempt.executable(),
                reason: GateFailureReason::GateStale {
                    gate_unix,
                    now_unix: now,
                    max_age_secs: MAX_GATE_AGE_SECS,
                },
            });
        }
        Ok(now)
    }

    fn tx_client_for(&self, chain: Chain) -> Result<&RpcClient, ExecError> {
        self.tx_clients
            .get(&chain)
            .ok_or(ExecError::Rpc(RpcError::UnconfiguredChain(chain)))
    }

    /// Resolves whether the configured gateway for `chain` accepts JSON-RPC 2.0 array batches,
    /// honoring `ErpcClient::is_json_rpc_batch_supported` and caching a one-time read-only
    /// 2-element `eth_chainId` probe per chain (`0` extra RTTs on subsequent bundles).
    ///
    /// Returns `(support, probed)` where `probed` is `true` only when a live network probe ran.
    async fn resolve_batch_support(
        &self,
        chain: Chain,
        first_tx_index: u32,
    ) -> Result<(BatchSupport, bool), ExecError> {
        let slot = self.batch_capability.get(chain_slot(chain));
        if !self.erpc.is_json_rpc_batch_supported(chain) {
            if let Some(flag) = slot {
                flag.store(BATCH_CAPABILITY_UNSUPPORTED, Ordering::Release);
            }
            return Ok((BatchSupport::Unsupported, false));
        }
        if let Some(flag) = slot {
            match flag.load(Ordering::Acquire) {
                BATCH_CAPABILITY_SUPPORTED => return Ok((BatchSupport::Supported, false)),
                BATCH_CAPABILITY_UNSUPPORTED => return Ok((BatchSupport::Unsupported, false)),
                _ => {}
            }
        }
        let Some(url) = self.erpc.config().endpoints().get(&chain) else {
            return Err(ExecError::Rpc(RpcError::UnconfiguredChain(chain)));
        };
        match probe_json_rpc_batch_support(&self.http, url).await {
            BatchProbeOutcome::Supported => {
                if let Some(flag) = slot {
                    flag.store(BATCH_CAPABILITY_SUPPORTED, Ordering::Release);
                }
                Ok((BatchSupport::Supported, true))
            }
            BatchProbeOutcome::Unsupported => {
                if let Some(flag) = slot {
                    flag.store(BATCH_CAPABILITY_UNSUPPORTED, Ordering::Release);
                }
                tracing::debug!(
                    %chain,
                    "gateway rejected read-only JSON-RPC batch probe; falling back to singleton eth_sendRawTransaction calls"
                );
                Ok((BatchSupport::Unsupported, true))
            }
            BatchProbeOutcome::TransientFailure(detail) => Err(ExecError::BroadcastFailed {
                chain,
                tx_index: first_tx_index,
                detail: format!("pre-broadcast JSON-RPC batch capability probe failed: {detail}"),
            }),
        }
    }
}

struct PreparedBatchTx<'a> {
    tx_index: u32,
    nonce: u64,
    tx_envelope_hash: B256,
    raw_bytes: &'a Bytes,
    expected_tx_hash: B256,
}

#[derive(Clone, Copy)]
enum EnvelopeVerificationInput<'a> {
    /// Envelopes signed in-process during the current `broadcast_bundle` call: ECDSA recovery
    /// already ran inside signing; verify all structural & hash invariants without repeating a
    /// second redundant `k256` public-key recovery.
    InProcessSigned(&'a [SignedEip1559Tx]),
    /// Externally signed raw EIP-2718 bytes: run full EIP-2718 RLP decode + `k256` ECDSA recovery
    /// + byte-identity verification against every [`SealedTxEnvelope`].
    ExternallySigned(&'a [Bytes]),
}

async fn send_raw_tx_and_verify_hash(
    rpc_client: &RpcClient,
    chain: Chain,
    tx_index: u32,
    raw_bytes: &Bytes,
    expected_tx_hash: B256,
) -> Result<B256, ExecError> {
    let raw_hex_param = AlloyBytes::from(raw_bytes.clone());
    let rpc_tx_hash: B256 = rpc_client
        .request("eth_sendRawTransaction", (raw_hex_param,))
        .await
        .map_err(|e| ExecError::BroadcastFailed {
            chain,
            tx_index,
            detail: e.to_string(),
        })?;
    if rpc_tx_hash != expected_tx_hash {
        return Err(ExecError::BroadcastFailed {
            chain,
            tx_index,
            detail: format!(
                "RPC returned mismatched tx_hash {rpc_tx_hash} != expected {expected_tx_hash}"
            ),
        });
    }
    Ok(rpc_tx_hash)
}

/// Submits an ordered JSON-RPC 2.0 batch of `eth_sendRawTransaction` calls AT MOST ONCE (zero
/// automatic retries on transport or RPC errors!), returning exact per-transaction verification
/// outcomes in 1:1 input order so partial batch successes can be committed atomically while
/// unacknowledged transactions remain `ReservedPendingBroadcast` for deterministic reconciliation.
async fn send_raw_txs_batch_and_verify_hashes(
    rpc_client: &RpcClient,
    chain: Chain,
    chunk: &[PreparedBatchTx<'_>],
) -> Result<Vec<Result<B256, ExecError>>, ExecError> {
    let mut batch = rpc_client.new_batch();
    let mut waiters = Vec::with_capacity(chunk.len());
    for tx in chunk {
        let raw_hex_param = AlloyBytes::from(Bytes::clone(tx.raw_bytes));
        let waiter = batch
            .add_call::<_, B256>("eth_sendRawTransaction", &(raw_hex_param,))
            .map_err(|e| ExecError::BroadcastFailed {
                chain,
                tx_index: tx.tx_index,
                detail: e.to_string(),
            })?;
        waiters.push(waiter);
    }

    let first_tx_index = chunk.first().map_or(0, |tx| tx.tx_index);
    batch.send().await.map_err(|e| ExecError::BroadcastFailed {
        chain,
        tx_index: first_tx_index,
        detail: e.to_string(),
    })?;

    let mut outcomes = Vec::with_capacity(chunk.len());
    for (tx, waiter) in chunk.iter().zip(waiters) {
        let outcome = match waiter.await {
            Ok(rpc_tx_hash) if rpc_tx_hash == tx.expected_tx_hash => Ok(rpc_tx_hash),
            Ok(rpc_tx_hash) => Err(ExecError::BroadcastFailed {
                chain,
                tx_index: tx.tx_index,
                detail: format!(
                    "RPC returned mismatched tx_hash {rpc_tx_hash} != expected {}",
                    tx.expected_tx_hash
                ),
            }),
            Err(e) => Err(ExecError::BroadcastFailed {
                chain,
                tx_index: tx.tx_index,
                detail: e.to_string(),
            }),
        };
        outcomes.push(outcome);
    }
    Ok(outcomes)
}

#[derive(Clone, Copy)]
enum PostAsyncEntryCheck {
    ConfirmedSucceeded,
    Reverted,
    NotConfirmed,
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper classifying one destination journal row against store-verified receipts"
)]
fn classify_post_async_entry(
    execution_id: ExecutionId,
    dst_chain: Chain,
    probe: &PostAsyncReceiptProbe,
    fallback_headers: &BTreeMap<u64, hpm_rpc::SnapshotHeader>,
    extra_receipts: &BTreeMap<B256, Option<CanonicalReceipt>>,
    entry: &JournalEntry,
    now_unix_secs: u64,
    reorgs_to_commit: &mut Vec<(ExecutionId, u32, B256, u64)>,
    confirmations_to_commit: &mut Vec<(ExecutionId, u32, TxConfirmation)>,
) -> Result<PostAsyncEntryCheck, ExecError> {
    let tx_index = entry.tx_index;
    match &entry.state {
        TxJournalState::Replaced { .. } => Ok(PostAsyncEntryCheck::NotConfirmed),
        &TxJournalState::Confirmed {
            tx_hash,
            block_hash,
            block_number,
            execution_status,
            ..
        } => {
            let is_canonical = if let Some(canonical) = probe.receipt(tx_hash) {
                canonical.header.block_hash == block_hash
                    && canonical.header.block_number == block_number
            } else if let Some(live_hdr) = fallback_headers.get(&block_number) {
                live_hdr.block_hash == block_hash
            } else {
                return Err(ExecError::Rpc(RpcError::BlockNotFound {
                    chain: dst_chain,
                    selector: block_number.to_string(),
                }));
            };
            if !is_canonical {
                reorgs_to_commit.push((execution_id, tx_index, block_hash, now_unix_secs));
                Ok(PostAsyncEntryCheck::NotConfirmed)
            } else if !execution_status.is_succeeded() {
                Ok(PostAsyncEntryCheck::Reverted)
            } else if entry.attempt_of(tx_hash).is_some() {
                Ok(PostAsyncEntryCheck::ConfirmedSucceeded)
            } else {
                Ok(PostAsyncEntryCheck::NotConfirmed)
            }
        }
        TxJournalState::ReservedPendingBroadcast
        | TxJournalState::Broadcasted { .. }
        | TxJournalState::Reorged { .. } => {
            let matched = attempt_hashes(entry).find_map(|tx_hash| {
                probe
                    .receipt(tx_hash)
                    .or_else(|| extra_receipts.get(&tx_hash).and_then(Option::as_ref))
                    .map(|canonical| (tx_hash, canonical))
            });
            let Some((tx_hash, canonical)) = matched else {
                return Ok(PostAsyncEntryCheck::NotConfirmed);
            };
            if canonical.receipt.from != entry.sender {
                return Err(ExecError::SenderMismatch {
                    expected: entry.sender,
                    signer: canonical.receipt.from,
                });
            }
            let block_hash = canonical.header.block_hash;
            let block_number = canonical.header.block_number;
            let logs = receipt_logs(&canonical.receipt, entry, block_hash)?;
            let execution_status = if canonical.receipt.status() {
                ReceiptExecutionStatus::Succeeded
            } else {
                ReceiptExecutionStatus::Reverted
            };
            let check = if execution_status.is_succeeded() {
                PostAsyncEntryCheck::ConfirmedSucceeded
            } else {
                PostAsyncEntryCheck::Reverted
            };
            confirmations_to_commit.push((
                execution_id,
                tx_index,
                TxConfirmation {
                    tx_hash,
                    block_hash,
                    block_number,
                    execution_status,
                    now_unix_secs,
                    logs,
                },
            ));
            Ok(check)
        }
    }
}

#[derive(Default)]
struct ChainReconcileOutput {
    resolved_outcomes: Vec<(usize, ReconciliationOutcome)>,
    reorgs_to_commit: Vec<(ExecutionId, u32, B256, u64)>,
    confirmations_to_commit: Vec<(usize, ExecutionId, u32, TxConfirmation)>,
}

struct ConfirmedEntryRow {
    slot_idx: usize,
    execution_id: ExecutionId,
    tx_index: u32,
    tx_hash: B256,
    block_hash: B256,
    block_number: u64,
    execution_status: ReceiptExecutionStatus,
    logs: Vec<ReceiptLog>,
}

fn map_batch_receipt_error_indexed(
    res: Result<BTreeMap<B256, Option<CanonicalReceipt>>, RpcError>,
    chain: Chain,
    entries: &[(usize, JournalEntry)],
) -> Result<BTreeMap<B256, Option<CanonicalReceipt>>, ExecError> {
    res.map_err(|error| match error {
        RpcError::InvalidReceipt { tx_hash, .. } => {
            let tx_index = entries
                .iter()
                .find(|(_, entry)| attempt_hashes(entry).any(|h| h == tx_hash))
                .or_else(|| entries.first())
                .map_or(0, |(_, entry)| entry.tx_index);
            ExecError::BroadcastFailed {
                chain,
                tx_index,
                detail: error.to_string(),
            }
        }
        _ => error.into(),
    })
}

fn map_batch_receipt_error_slice(
    res: Result<BTreeMap<B256, Option<CanonicalReceipt>>, RpcError>,
    chain: Chain,
    entries: &[JournalEntry],
) -> Result<BTreeMap<B256, Option<CanonicalReceipt>>, ExecError> {
    res.map_err(|error| match error {
        RpcError::InvalidReceipt { tx_hash, .. } => {
            let tx_index = entries
                .iter()
                .find(|entry| attempt_hashes(entry).any(|h| h == tx_hash))
                .or_else(|| entries.first())
                .map_or(0, |entry| entry.tx_index);
            ExecError::BroadcastFailed {
                chain,
                tx_index,
                detail: error.to_string(),
            }
        }
        _ => error.into(),
    })
}

/// The hashes of every attempt `entry` sent: its current signed bytes, then the attempts they
/// replaced, newest first.
fn attempt_hashes(entry: &JournalEntry) -> impl Iterator<Item = B256> + '_ {
    std::iter::once(entry.raw_tx_digest)
        .chain(entry.executable.iter().flat_map(|record| {
            record
                .superseded
                .iter()
                .rev()
                .map(|attempt| attempt.tx_hash)
        }))
        .chain(
            entry
                .superseded_attempts
                .iter()
                .rev()
                .map(|attempt| attempt.tx_hash),
        )
}

/// Validates that `replacement_raw_eip2718` is a strictly fee-only re-price of the approved
/// bundle transaction persisted in `entry`, matching `(chain, sender, nonce, to, value, input,
/// gas_limit)`, `entry.tx_envelope_hash`, and `fee_ceiling`.
fn verify_bundle_reprice_envelope(
    entry: &JournalEntry,
    replacement_raw_eip2718: Bytes,
    fee_ceiling: &FeeCeiling,
) -> Result<SignedEnvelope, ExecError> {
    if entry.executable.is_some() {
        return Err(ExecError::JournalTransitionError {
            execution_id: entry.execution_id,
            tx_index: entry.tx_index,
            detail: Cow::Borrowed(
                "executable rows must be replaced via submit_replacement with a ReplacementAuthorization",
            ),
        });
    }
    if !entry.state.is_pending_reconciliation() {
        return Err(ExecError::JournalTransitionError {
            execution_id: entry.execution_id,
            tx_index: entry.tx_index,
            detail: Cow::Borrowed("cannot replace Confirmed or already-Replaced tx"),
        });
    }
    validate_entry_recovery_metadata(entry)?;
    let orig = SignedEnvelope::decode(entry.chain, Bytes::copy_from_slice(&entry.raw_eip2718))?;
    if orig.sender() != entry.sender || orig.nonce() != entry.nonce {
        return Err(ExecError::JournalTransitionError {
            execution_id: entry.execution_id,
            tx_index: entry.tx_index,
            detail: Cow::Borrowed("journaled raw_eip2718 disagrees with persisted sender or nonce"),
        });
    }
    let replacement = SignedEnvelope::decode(entry.chain, replacement_raw_eip2718)?;
    if replacement.sender() != entry.sender {
        return Err(ExecError::SenderMismatch {
            expected: entry.sender,
            signer: replacement.sender(),
        });
    }
    if replacement.nonce() != entry.nonce {
        return Err(ExecError::EnvelopeTampered {
            tx_index: entry.tx_index,
            field: "nonce",
        });
    }
    if replacement.to() != orig.to() {
        return Err(ExecError::EnvelopeTampered {
            tx_index: entry.tx_index,
            field: "to",
        });
    }
    if replacement.value() != orig.value() {
        return Err(ExecError::EnvelopeTampered {
            tx_index: entry.tx_index,
            field: "value",
        });
    }
    if replacement.input() != orig.input() {
        return Err(ExecError::EnvelopeTampered {
            tx_index: entry.tx_index,
            field: "input",
        });
    }
    if replacement.gas_limit() != orig.gas_limit() {
        return Err(ExecError::EnvelopeTampered {
            tx_index: entry.tx_index,
            field: "gas_limit",
        });
    }
    let recomputed_envelope_hash = SealedTxEnvelope {
        to: replacement.to(),
        value: replacement.value(),
        nonce: replacement.nonce(),
        data: Bytes::copy_from_slice(replacement.input()),
    }
    .tx_digest(entry.chain, entry.sender);
    if recomputed_envelope_hash != entry.tx_envelope_hash {
        return Err(ExecError::EnvelopeTampered {
            tx_index: entry.tx_index,
            field: "tx_envelope_hash",
        });
    }
    let Some(journal_ceiling) = entry.approved_fee_ceiling else {
        return Err(ExecError::JournalTransitionError {
            execution_id: entry.execution_id,
            tx_index: entry.tx_index,
            detail: Cow::Borrowed(
                "legacy journal entry lacks persisted approved_fee_ceiling; refusing uncapped fee replacement",
            ),
        });
    };
    let effective_ceiling = FeeCeiling {
        max_fee_per_gas: journal_ceiling
            .max_fee_per_gas
            .min(fee_ceiling.max_fee_per_gas),
        max_priority_fee_per_gas: journal_ceiling
            .max_priority_fee_per_gas
            .min(fee_ceiling.max_priority_fee_per_gas),
    };
    replacement
        .fees()
        .within(&effective_ceiling)
        .map_err(|breach| ExecError::AboveCeiling {
            executable: ExecutableId(entry.execution_id.0),
            breach,
        })?;
    Ok(replacement)
}

fn validate_approved_bundle_fee_ceiling(
    execution_id: ExecutionId,
    bundle: &LoweredBundle,
    approved_fee_ceiling: &FeeCeiling,
) -> Result<(), ExecError> {
    if approved_fee_ceiling.max_priority_fee_per_gas > approved_fee_ceiling.max_fee_per_gas {
        return Err(ExecError::AboveCeiling {
            executable: ExecutableId(execution_id.0),
            breach: CeilingBreach::PriorityFee {
                offered: approved_fee_ceiling.max_priority_fee_per_gas,
                ceiling: approved_fee_ceiling.max_fee_per_gas,
            },
        });
    }
    let initial_fees = TxFees {
        max_fee_per_gas: bundle.max_fee_per_gas,
        max_priority_fee_per_gas: bundle.max_priority_fee_per_gas,
    };
    initial_fees
        .within(approved_fee_ceiling)
        .map_err(|breach| ExecError::AboveCeiling {
            executable: ExecutableId(execution_id.0),
            breach,
        })
}

fn verify_staged_replacement_envelope_for_recovery(entry: &JournalEntry) -> Result<(), ExecError> {
    if entry.executable.is_some() {
        return Err(ExecError::JournalTransitionError {
            execution_id: entry.execution_id,
            tx_index: entry.tx_index,
            detail: Cow::Borrowed(
                "executable rows cannot bind bundle fee-bump replacements during recovery",
            ),
        });
    }
    let Some(prev) = entry.superseded_attempts.last() else {
        return Err(ExecError::JournalTransitionError {
            execution_id: entry.execution_id,
            tx_index: entry.tx_index,
            detail: Cow::Borrowed(
                "staged fee-bump replacement lacks superseded attempt history for recovery",
            ),
        });
    };
    let Some(persisted_ceiling) = entry.approved_fee_ceiling else {
        return Err(ExecError::JournalTransitionError {
            execution_id: entry.execution_id,
            tx_index: entry.tx_index,
            detail: Cow::Borrowed(
                "staged fee-bump replacement lacks persisted approved_fee_ceiling",
            ),
        });
    };
    let staged = SignedEnvelope::decode(entry.chain, Bytes::copy_from_slice(&entry.raw_eip2718))?;
    if staged.tx_hash() != entry.raw_tx_digest
        || staged.sender() != entry.sender
        || staged.nonce() != entry.nonce
    {
        return Err(ExecError::JournalTransitionError {
            execution_id: entry.execution_id,
            tx_index: entry.tx_index,
            detail: Cow::Borrowed(
                "staged fee-bump replacement bytes disagree with persisted digest, sender, or nonce",
            ),
        });
    }
    let recomputed_envelope_hash = SealedTxEnvelope {
        to: staged.to(),
        value: staged.value(),
        nonce: staged.nonce(),
        data: Bytes::copy_from_slice(staged.input()),
    }
    .tx_digest(entry.chain, entry.sender);
    if recomputed_envelope_hash != entry.tx_envelope_hash {
        return Err(ExecError::EnvelopeTampered {
            tx_index: entry.tx_index,
            field: "tx_envelope_hash",
        });
    }
    staged
        .fees()
        .within(&persisted_ceiling)
        .map_err(|breach| ExecError::AboveCeiling {
            executable: ExecutableId(entry.execution_id.0),
            breach,
        })?;
    check_fee_bump(
        TxFees {
            max_fee_per_gas: prev.max_fee_per_gas,
            max_priority_fee_per_gas: prev.max_priority_fee_per_gas,
        },
        staged.fees(),
    )?;
    Ok(())
}

fn validate_wave1_replacement_bundle(
    entry: &JournalEntry,
    bundle: Option<&LoweredBundle>,
) -> Result<(), ExecError> {
    let first_b = entry
        .required_boundaries
        .first()
        .copied()
        .unwrap_or(BoundaryId(0));
    let Some(bundle) = bundle else {
        return Err(ExecError::InvalidBoundaryReservation {
            boundary_id: first_b,
            detail: Cow::Borrowed(
                "Wave 1+ fee-bump replacement requires the sealed LoweredBundle to authenticate claim binding",
            ),
        });
    };
    bundle.validate_sealed_invariants()?;
    if bundle.compute_execution_id() != entry.execution_id
        || bundle.chain != entry.chain
        || bundle.sender != entry.sender
    {
        return Err(ExecError::InvalidBoundaryReservation {
            boundary_id: first_b,
            detail: Cow::Borrowed(
                "Wave 1+ fee-bump replacement bundle disagrees with persisted execution_id, chain, or sender",
            ),
        });
    }
    Ok(())
}

fn bind_fee_bump_replacement_on_claims(
    entry: &JournalEntry,
    saga_store: Option<&CrossChainSagaStore>,
    bundle: Option<&LoweredBundle>,
    tx_index: u32,
    replacement_raw_eip2718: &[u8],
    now_unix_secs: u64,
) -> Result<(), ExecError> {
    let first_b = entry
        .required_boundaries
        .first()
        .copied()
        .unwrap_or(BoundaryId(0));
    let Some(store) = saga_store else {
        return Err(ExecError::MissingBoundaryReservation {
            boundary_id: first_b,
        });
    };
    let Some(bundle) = bundle else {
        return Err(ExecError::InvalidBoundaryReservation {
            boundary_id: first_b,
            detail: Cow::Borrowed(
                "Wave 1+ fee-bump replacement requires the sealed LoweredBundle to bind replacement tx hash",
            ),
        });
    };
    let claim_refs: Vec<(B256, B256)> = entry
        .boundary_claim_refs
        .iter()
        .map(|claim_ref| (claim_ref.saga_id, claim_ref.claim_id))
        .collect();
    store
        .bind_fee_bump_replacement_atomic(
            &claim_refs,
            bundle,
            tx_index,
            entry.tx_envelope_hash,
            replacement_raw_eip2718,
            now_unix_secs,
        )
        .map_err(|_| ExecError::InvalidBoundaryReservation {
            boundary_id: first_b,
            detail: Cow::Borrowed(
                "Wave 1+ submission claim rejected fee-bump replacement envelope binding",
            ),
        })?;
    Ok(())
}

/// The logs of a canonical receipt of `entry`'s transaction in block `block_hash`, refusing a
/// removed log and one that names another transaction or block.
fn receipt_logs(
    receipt: &TransactionReceipt,
    entry: &JournalEntry,
    block_hash: B256,
) -> Result<Vec<ReceiptLog>, ExecError> {
    receipt
        .logs()
        .iter()
        .map(|log| {
            let foreign = log.removed
                || log
                    .transaction_hash
                    .is_some_and(|hash| hash != receipt.transaction_hash)
                || log.block_hash.is_some_and(|hash| hash != block_hash);
            match (log.log_index, foreign) {
                (Some(log_index), false) => Ok(ReceiptLog {
                    log_index,
                    address: log.inner.address,
                    topics: log.inner.data.topics().to_vec(),
                    data: AlloyBytes::clone(&log.inner.data.data),
                }),
                _ => Err(ExecError::BroadcastFailed {
                    chain: entry.chain,
                    tx_index: entry.tx_index,
                    detail: "receipt log is removed, unindexed or of another transaction or block"
                        .to_owned(),
                }),
            }
        })
        .collect()
}
fn validate_resumable_entry(entry: &JournalEntry) -> Result<(), ExecError> {
    if entry.state != TxJournalState::ReservedPendingBroadcast {
        return Err(ExecError::JournalTransitionError {
            execution_id: entry.execution_id,
            tx_index: entry.tx_index,
            detail: Cow::Borrowed(
                "resume_pending_broadcast requires ReservedPendingBroadcast state",
            ),
        });
    }
    validate_entry_recovery_metadata(entry)
}

fn validate_entry_recovery_metadata(entry: &JournalEntry) -> Result<(), ExecError> {
    if entry.submission_rail.is_private_pbs() {
        return Err(ExecError::JournalTransitionError {
            execution_id: entry.execution_id,
            tx_index: entry.tx_index,
            detail: Cow::Borrowed(
                "refusing to broadcast PrivatePbsBundle journal entry over public eth_sendRawTransaction; use guardian PBS resume",
            ),
        });
    }
    if entry.schema_version < CURRENT_JOURNAL_SCHEMA_VERSION
        || entry.bundle_expires_at_unix_secs == 0
        || entry.approval_expires_at_unix_secs == 0
    {
        return Err(ExecError::JournalTransitionError {
            execution_id: entry.execution_id,
            tx_index: entry.tx_index,
            detail: Cow::Borrowed(
                "legacy journal entry lacks persisted deadlines/schema v2 metadata; run backfill_legacy_pending_entry first",
            ),
        });
    }
    if entry.raw_eip2718.is_empty() || keccak256(&entry.raw_eip2718) != entry.raw_tx_digest {
        return Err(ExecError::RlpDecodeError(Cow::Borrowed(
            "journaled raw_eip2718 missing or does not match raw_tx_digest",
        )));
    }
    Ok(())
}

fn bind_required_claims_atomic(
    saga_store: &CrossChainSagaStore,
    auth: &BroadcastAuthorization<'_>,
    raw_vecs: &[Vec<u8>],
    bind_now: u64,
) -> Result<(), ExecError> {
    let mut required_claims: Vec<&BoundarySubmissionClaim> =
        Vec::with_capacity(auth.bundle.required_boundaries.len());
    for &req_b in &auth.bundle.required_boundaries {
        let Some(claim) = auth
            .boundary_claims
            .iter()
            .find(|c| c.boundary_id() == req_b)
        else {
            return Err(ExecError::MissingBoundaryReservation { boundary_id: req_b });
        };
        required_claims.push(claim);
    }
    saga_store.bind_submission_claims_envelopes_atomic(
        &required_claims,
        auth.bundle,
        raw_vecs,
        bind_now,
    )?;
    Ok(())
}

struct RecoveryClaimTarget {
    boundary: BoundaryId,
    saga: B256,
    claim: B256,
}

struct RecoveryClaimBatch<'a> {
    store: &'a CrossChainSagaStore,
    all_claims: Vec<RecoveryClaimTarget>,
    has_unbound: bool,
    has_unbound_replacement: bool,
}

enum OrderedRecoveryClaimRefs<'a> {
    Aligned(&'a [crate::journal::PersistedBoundaryClaimRef]),
    Reordered(Vec<&'a crate::journal::PersistedBoundaryClaimRef>),
}

impl<'a> OrderedRecoveryClaimRefs<'a> {
    const fn len(&self) -> usize {
        match self {
            Self::Aligned(slice) => slice.len(),
            Self::Reordered(vec) => vec.len(),
        }
    }

    fn get(&self, idx: usize) -> Option<&'a crate::journal::PersistedBoundaryClaimRef> {
        match self {
            Self::Aligned(slice) => slice.get(idx),
            Self::Reordered(vec) => vec.get(idx).copied(),
        }
    }
}

#[derive(Clone, Copy)]
enum RecoveryClaimBindingState {
    BoundCurrent,
    Unbound,
    UnboundReplacement,
}

fn verify_and_classify_live_recovery_claim(
    entry: &JournalEntry,
    claim_ref: &crate::journal::PersistedBoundaryClaimRef,
    live: &hpm_bridge::ActiveSubmissionClaimRecord,
) -> Result<RecoveryClaimBindingState, ExecError> {
    let req_b = claim_ref.boundary_id;
    if live.approved_spend_amount != claim_ref.approved_spend_amount
        || live.approval_expires_at_unix_secs != claim_ref.approval_expires_at_unix_secs
    {
        return Err(ExecError::InvalidBoundaryReservation {
            boundary_id: req_b,
            detail: Cow::Borrowed(
                "live CrossChainSagaStore claim disagrees with persisted journal metadata",
            ),
        });
    }
    if live.bound_tx_hashes.is_empty() {
        return Ok(RecoveryClaimBindingState::Unbound);
    }
    if live.is_tx_hash_bound_at(entry.tx_index, entry.raw_tx_digest) {
        return Ok(RecoveryClaimBindingState::BoundCurrent);
    }
    if entry
        .superseded_attempts
        .iter()
        .any(|prev| live.is_tx_hash_bound_at(entry.tx_index, prev.tx_hash))
    {
        return Ok(RecoveryClaimBindingState::UnboundReplacement);
    }
    Err(ExecError::InvalidBoundaryReservation {
        boundary_id: req_b,
        detail: Cow::Borrowed(
            "live CrossChainSagaStore claim is bound to an unrelated transaction hash",
        ),
    })
}

fn build_recovery_claim_queries<'a>(
    required_boundaries: &[BoundaryId],
    claim_refs: &'a [crate::journal::PersistedBoundaryClaimRef],
    now_unix_secs: u64,
) -> Result<
    (
        OrderedRecoveryClaimRefs<'a>,
        Vec<hpm_bridge::SubmissionClaimVerificationQuery>,
    ),
    ExecError,
> {
    // Fast path: `claim_refs` is persisted in the exact order of `required_boundaries`, avoiding
    // both `BTreeMap` and `ordered_refs` allocations; fall back to `O(B log B)` `BTreeMap` lookup
    // when reordered while preserving first-match semantics.
    let aligned = required_boundaries
        .iter()
        .zip(claim_refs.iter())
        .all(|(&req_b, claim_ref)| claim_ref.boundary_id == req_b);
    let mut queries: Vec<hpm_bridge::SubmissionClaimVerificationQuery> =
        Vec::with_capacity(required_boundaries.len());

    if aligned {
        for (&req_b, claim_ref) in required_boundaries.iter().zip(claim_refs.iter()) {
            if now_unix_secs >= claim_ref.approval_expires_at_unix_secs {
                return Err(ExecError::InvalidBoundaryReservation {
                    boundary_id: req_b,
                    detail: Cow::Borrowed(
                        "persisted boundary approval expired prior to recovery binding",
                    ),
                });
            }
            queries.push(hpm_bridge::SubmissionClaimVerificationQuery {
                claim_id: claim_ref.claim_id,
                saga_id: claim_ref.saga_id,
                expected_boundary: req_b,
            });
        }
        return Ok((OrderedRecoveryClaimRefs::Aligned(claim_refs), queries));
    }

    let mut by_boundary: BTreeMap<BoundaryId, &crate::journal::PersistedBoundaryClaimRef> =
        BTreeMap::new();
    for claim_ref in claim_refs {
        let _ = by_boundary
            .entry(claim_ref.boundary_id)
            .or_insert(claim_ref);
    }

    let mut ordered_refs: Vec<&crate::journal::PersistedBoundaryClaimRef> =
        Vec::with_capacity(required_boundaries.len());
    for &req_b in required_boundaries {
        let Some(&claim_ref) = by_boundary.get(&req_b) else {
            return Err(ExecError::MissingBoundaryReservation { boundary_id: req_b });
        };
        if now_unix_secs >= claim_ref.approval_expires_at_unix_secs {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: req_b,
                detail: Cow::Borrowed(
                    "persisted boundary approval expired prior to recovery binding",
                ),
            });
        }
        ordered_refs.push(claim_ref);
        queries.push(hpm_bridge::SubmissionClaimVerificationQuery {
            claim_id: claim_ref.claim_id,
            saga_id: claim_ref.saga_id,
            expected_boundary: req_b,
        });
    }
    Ok((OrderedRecoveryClaimRefs::Reordered(ordered_refs), queries))
}

fn collect_recovery_claim_batch<'a>(
    execution_id: ExecutionId,
    entry: &JournalEntry,
    saga_store: Option<&'a CrossChainSagaStore>,
    now_unix_secs: u64,
) -> Result<RecoveryClaimBatch<'a>, ExecError> {
    if entry.required_boundaries.is_empty()
        || entry.boundary_claim_refs.len() != entry.required_boundaries.len()
    {
        return Err(ExecError::InvalidBoundaryReservation {
            boundary_id: entry
                .required_boundaries
                .first()
                .copied()
                .unwrap_or(BoundaryId(0)),
            detail: Cow::Borrowed(
                "persisted boundary claim refs missing or disagree with required_boundaries",
            ),
        });
    }
    let Some(store) = saga_store else {
        return Err(ExecError::MissingBoundaryReservation {
            boundary_id: entry
                .required_boundaries
                .first()
                .copied()
                .unwrap_or(BoundaryId(0)),
        });
    };

    let (ordered_refs, queries) = build_recovery_claim_queries(
        &entry.required_boundaries,
        &entry.boundary_claim_refs,
        now_unix_secs,
    )?;
    let live_claims = store
        .verify_active_submission_claims_batch(&queries, execution_id, now_unix_secs)
        .map_err(|err| ExecError::InvalidBoundaryReservation {
            boundary_id: err.boundary_id,
            detail: Cow::Borrowed("live CrossChainSagaStore submission claim verification failed"),
        })?;
    if live_claims.len() != ordered_refs.len() {
        return Err(ExecError::InvalidBoundaryReservation {
            boundary_id: entry
                .required_boundaries
                .first()
                .copied()
                .unwrap_or(BoundaryId(0)),
            detail: Cow::Borrowed("live CrossChainSagaStore submission claim verification failed"),
        });
    }

    let mut all_claims: Vec<RecoveryClaimTarget> =
        Vec::with_capacity(entry.required_boundaries.len());
    let mut has_unbound = false;
    let mut has_unbound_replacement = false;
    for (idx, live) in live_claims.iter().enumerate() {
        let Some(claim_ref) = ordered_refs.get(idx) else {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: entry
                    .required_boundaries
                    .get(idx)
                    .copied()
                    .unwrap_or(BoundaryId(0)),
                detail: Cow::Borrowed(
                    "persisted boundary claim refs missing or disagree with required_boundaries",
                ),
            });
        };
        let req_b = claim_ref.boundary_id;
        match verify_and_classify_live_recovery_claim(entry, claim_ref, live)? {
            RecoveryClaimBindingState::BoundCurrent => {}
            RecoveryClaimBindingState::Unbound => has_unbound = true,
            RecoveryClaimBindingState::UnboundReplacement => has_unbound_replacement = true,
        }
        all_claims.push(RecoveryClaimTarget {
            boundary: req_b,
            saga: claim_ref.saga_id,
            claim: claim_ref.claim_id,
        });
    }
    Ok(RecoveryClaimBatch {
        store,
        all_claims,
        has_unbound,
        has_unbound_replacement,
    })
}

#[cfg(test)]
fn make_test_saga_record(
    idx: u32,
    saga_id: B256,
    receipt_key: B256,
    execution_id: ExecutionId,
    now: u64,
    expires_at: u64,
) -> SagaRecord {
    let sender = Address::repeat_byte(0x22);
    let emitter = Address::repeat_byte(0x33);
    let dst_asset = hpm_domain::AssetId::native(Chain::Base);
    let amount = alloy_primitives::U256::from(1_000_000_000_000_000u64);
    let dst_block_hash = B256::repeat_byte(0x77);
    let dst_block_number = 26_515_168u64;
    SagaRecord {
        schema_version: hpm_bridge::CURRENT_SAGA_SCHEMA_VERSION,
        saga_id,
        boundary_id: BoundaryId(idx.saturating_add(1)),
        protocol: hpm_bridge::BridgeProtocol::AcrossV3,
        strategy: hpm_domain::AsyncExecutionStrategy::ParallelPreAsync,
        pre_async_executed: false,
        src_chain: Chain::EthereumMainnet,
        dst_chain: Chain::Base,
        sender,
        recipient: sender,
        expected_src_emitter: emitter,
        expected_dst_asset: dst_asset,
        expected_dst_emitter: emitter,
        expected_source_bridge_id: Some(hpm_bridge::SourceBridgeCorrelationId::AcrossDepositId(
            alloy_primitives::U256::from(idx.saturating_add(1)),
        )),
        source_receipt_verified: true,
        amount_in: amount,
        min_amount_out: amount,
        fill_deadline_unix_secs: now.saturating_add(3_600),
        sla_timeout_unix_secs: now.saturating_add(1_800),
        state: hpm_bridge::SagaState::PostAsyncApproved,
        source_exec_id: Some(ExecutionId(B256::repeat_byte(0xAA))),
        source_nonce_lease_digest: Some(B256::repeat_byte(0xBB)),
        source_tx_hash: Some(B256::repeat_byte(0xCC)),
        source_block_hash: Some(B256::repeat_byte(0xDD)),
        source_block_number: Some(21_000_000),
        observed_receipt_key: Some(receipt_key),
        observed_dst_block_hash: Some(dst_block_hash),
        observed_dst_block_number: Some(dst_block_number),
        reserved_receipt_key: Some(receipt_key),
        reserve_count: 1,
        verified_delivered_amount: amount,
        dst_block_hash: Some(dst_block_hash),
        dst_block_number: Some(dst_block_number),
        superseded_by: None,
        post_async_approval: Some(hpm_bridge::PostAsyncApprovalRecord {
            version: 1,
            exec_id: execution_id,
            spend_amt: amount,
            expires_at_unix_secs: expires_at,
            approved_at_unix_secs: now.saturating_sub(2),
        }),
        post_async_approval_version: 1,
        post_async_spent: alloy_primitives::U256::ZERO,
        post_async_tx_hash: None,
        post_async_block_hash: None,
        post_async_block_number: None,
        refund_tx_hash: None,
        status_note: None,
        created_at_unix_secs: now.saturating_sub(20),
        updated_at_unix_secs: now.saturating_sub(2),
    }
}

#[cfg(test)]
fn make_test_saga_and_claim(
    idx: u32,
    execution_id: ExecutionId,
    bound_tx_hashes: Vec<B256>,
    now: u64,
    expires_at: u64,
) -> (
    SagaRecord,
    hpm_bridge::ReceiptReservationRecord,
    hpm_bridge::ActiveSubmissionClaimRecord,
) {
    let sender = Address::repeat_byte(0x22);
    let dst_asset = hpm_domain::AssetId::native(Chain::Base);
    let amount = alloy_primitives::U256::from(1_000_000_000_000_000u64);
    let b_id = BoundaryId(idx.saturating_add(1));

    let mut saga_bytes = [0u8; 32];
    saga_bytes[0] = 0x51;
    saga_bytes[28..32].copy_from_slice(&idx.to_be_bytes());
    let saga_id = B256::from(saga_bytes);

    let mut rcpt_bytes = [0u8; 32];
    rcpt_bytes[0] = 0x61;
    rcpt_bytes[28..32].copy_from_slice(&idx.to_be_bytes());
    let receipt_key = B256::from(rcpt_bytes);

    let dst_block_hash = B256::repeat_byte(0x77);
    let dst_block_number = 26_515_168u64;
    let envelopes_authenticated = !bound_tx_hashes.is_empty();
    let saga = make_test_saga_record(idx, saga_id, receipt_key, execution_id, now, expires_at);
    let receipt_rec = hpm_bridge::ReceiptReservationRecord {
        receipt_key,
        owner_saga_id: saga_id,
        claim_count: 1,
        protocol: hpm_bridge::BridgeProtocol::AcrossV3,
        dst_block_hash,
        dst_block_number,
        verified_delivered_amount: amount,
        reserved_at_unix_secs: now.saturating_sub(5),
    };
    let mut claim_rec = hpm_bridge::ActiveSubmissionClaimRecord {
        claim_id: B256::ZERO,
        saga_id,
        boundary_id: b_id,
        receipt_key,
        exec_id: execution_id,
        expected_sender: sender,
        total_bundle_txs: 1,
        sealed_bundle_digest: B256::repeat_byte(0x44),
        bound_tx_hashes,
        bound_nonces: if envelopes_authenticated {
            vec![7]
        } else {
            Vec::new()
        },
        bound_replacement_tx_hashes: if envelopes_authenticated {
            vec![Vec::new()]
        } else {
            Vec::new()
        },
        envelopes_authenticated,
        dst_asset,
        recipient: sender,
        verified_delivered_amount: amount,
        approved_spend_amount: amount,
        certified_debit_amount: amount,
        simulation_outcome_digest: B256::repeat_byte(0x55),
        approval_version: 1,
        approval_expires_at_unix_secs: expires_at,
        claimed_at_unix_secs: now.saturating_sub(1),
        dst_block_hash,
        dst_block_number,
    };
    claim_rec.claim_id = claim_rec.compute_claim_id();
    (saga, receipt_rec, claim_rec)
}

#[cfg(test)]
type SeededRecoveryFixture = (
    CrossChainSagaStore,
    Vec<BoundaryId>,
    Vec<crate::journal::PersistedBoundaryClaimRef>,
);

#[cfg(test)]
fn seed_recovery_claim_fixture(
    db_path: &std::path::Path,
    count: u32,
    execution_id: ExecutionId,
    bound_tx_hash: Option<B256>,
    now: u64,
    expires_at: u64,
) -> Result<SeededRecoveryFixture, String> {
    let db = redb::Database::create(db_path).map_err(|e| format!("create redb: {e}"))?;
    let sagas_tbl: redb::TableDefinition<'_, &[u8; 32], &[u8]> =
        redb::TableDefinition::new("bridge_sagas");
    let receipt_tbl: redb::TableDefinition<'_, &[u8; 32], &[u8]> =
        redb::TableDefinition::new("receipt_res");
    let claims_tbl: redb::TableDefinition<'_, &[u8; 32], &[u8]> =
        redb::TableDefinition::new("submission_claims");
    let cap = usize::try_from(count).unwrap_or(0);
    let mut boundaries = Vec::with_capacity(cap);
    let mut claim_refs = Vec::with_capacity(cap);
    let wtxn = db.begin_write().map_err(|e| format!("begin_write: {e}"))?;
    {
        let mut sagas = wtxn
            .open_table(sagas_tbl)
            .map_err(|e| format!("open sagas: {e}"))?;
        let mut receipts = wtxn
            .open_table(receipt_tbl)
            .map_err(|e| format!("open receipts: {e}"))?;
        let mut claims = wtxn
            .open_table(claims_tbl)
            .map_err(|e| format!("open claims: {e}"))?;

        for i in 0..count {
            let bound = bound_tx_hash.map_or_else(Vec::new, |h| vec![h]);
            let (saga, rcpt, claim_rec) =
                make_test_saga_and_claim(i, execution_id, bound, now, expires_at);
            let saga_json = serde_json::to_vec(&saga).map_err(|e| format!("enc saga: {e}"))?;
            let rcpt_json = serde_json::to_vec(&rcpt).map_err(|e| format!("enc rcpt: {e}"))?;
            let claim_json =
                serde_json::to_vec(&claim_rec).map_err(|e| format!("enc claim: {e}"))?;
            let _ = sagas
                .insert(&saga.saga_id.0, saga_json.as_slice())
                .map_err(|e| format!("ins saga: {e}"))?;
            let _ = receipts
                .insert(&rcpt.receipt_key.0, rcpt_json.as_slice())
                .map_err(|e| format!("ins rcpt: {e}"))?;
            let _ = claims
                .insert(&saga.saga_id.0, claim_json.as_slice())
                .map_err(|e| format!("ins claim: {e}"))?;
            boundaries.push(saga.boundary_id);
            claim_refs.push(crate::journal::PersistedBoundaryClaimRef {
                boundary_id: saga.boundary_id,
                saga_id: saga.saga_id,
                claim_id: claim_rec.claim_id,
                approval_expires_at_unix_secs: expires_at,
                approved_spend_amount: claim_rec.approved_spend_amount,
            });
        }
    }
    wtxn.commit().map_err(|e| format!("commit: {e}"))?;
    drop(db);
    let store = CrossChainSagaStore::open(db_path).map_err(|e| format!("open store: {e}"))?;
    store
        .verify_store_invariants()
        .map_err(|e| format!("invariants: {e}"))?;
    Ok((store, boundaries, claim_refs))
}

#[cfg(test)]
fn make_recovery_entry(
    execution_id: ExecutionId,
    raw_tx_digest: B256,
    required_boundaries: Vec<BoundaryId>,
    boundary_claim_refs: Vec<crate::journal::PersistedBoundaryClaimRef>,
    now: u64,
    expires_at: u64,
) -> JournalEntry {
    JournalEntry {
        schema_version: CURRENT_JOURNAL_SCHEMA_VERSION,
        execution_id,
        tx_index: 0,
        total_bundle_txs: 1,
        chain: Chain::Base,
        sender: Address::repeat_byte(0x22),
        nonce: 7,
        tx_envelope_hash: B256::repeat_byte(0x88),
        raw_tx_digest,
        raw_eip2718: vec![0x02, 0xc0],
        bundle_expires_at_unix_secs: expires_at,
        approval_expires_at_unix_secs: expires_at,
        wave: 1,
        required_boundaries,
        boundary_claim_refs,
        max_fee_per_gas: 1_000_000_000,
        max_priority_fee_per_gas: 100_000_000,
        approved_fee_ceiling: None,
        created_at_unix_secs: now,
        updated_at_unix_secs: now,
        state: TxJournalState::ReservedPendingBroadcast,
        executable: None,
        superseded_attempts: Vec::new(),
        submission_rail: SubmissionRail::PublicRpc,
    }
}

#[cfg(test)]
fn digest_recovery_batch(batch: &RecoveryClaimBatch<'_>) -> B256 {
    let mut buf = Vec::with_capacity(batch.all_claims.len().saturating_mul(68).saturating_add(2));
    buf.push(u8::from(batch.has_unbound));
    buf.push(u8::from(batch.has_unbound_replacement));
    for c in &batch.all_claims {
        buf.extend_from_slice(&c.boundary.0.to_be_bytes());
        buf.extend_from_slice(c.saga.as_slice());
        buf.extend_from_slice(c.claim.as_slice());
    }
    keccak256(&buf)
}

#[cfg(test)]
#[test]
fn collect_recovery_claim_batch_matches_aligned_and_reversed_multi_boundary_claims()
-> Result<(), String> {
    let now = 1_764_370_500u64;
    let expires_at = now.saturating_add(600);
    let exec_id = ExecutionId(B256::repeat_byte(0x11));
    let tx_digest = B256::repeat_byte(0x99);
    let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;

    let (store, boundaries, claim_refs) = seed_recovery_claim_fixture(
        &dir.path().join("multi64.redb"),
        64,
        exec_id,
        Some(tx_digest),
        now,
        expires_at,
    )?;
    let mut reversed_refs = claim_refs.clone();
    reversed_refs.reverse();

    let aligned_entry = make_recovery_entry(
        exec_id,
        tx_digest,
        boundaries.clone(),
        claim_refs,
        now,
        expires_at,
    );
    let reversed_entry = make_recovery_entry(
        exec_id,
        tx_digest,
        boundaries.clone(),
        reversed_refs,
        now,
        expires_at,
    );

    let aligned_batch = collect_recovery_claim_batch(exec_id, &aligned_entry, Some(&store), now)
        .map_err(|e| format!("aligned batch: {e}"))?;
    let reversed_batch = collect_recovery_claim_batch(exec_id, &reversed_entry, Some(&store), now)
        .map_err(|e| format!("reversed batch: {e}"))?;

    if aligned_batch.all_claims.len() != 64 || reversed_batch.all_claims.len() != 64 {
        return Err(String::from("expected 64 recovery claims"));
    }
    if digest_recovery_batch(&aligned_batch) != digest_recovery_batch(&reversed_batch) {
        return Err(String::from(
            "aligned and reversed recovery claim batches must produce identical digests",
        ));
    }
    for (idx, target) in aligned_batch.all_claims.iter().enumerate() {
        if Some(&target.boundary) != boundaries.get(idx) {
            return Err(format!("boundary order mismatch at {idx}"));
        }
    }
    if aligned_batch.has_unbound || aligned_batch.has_unbound_replacement {
        return Err(String::from("bound claims must not flag unbound state"));
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn collect_recovery_claim_batch_handles_missing_expired_and_binding_states() -> Result<(), String> {
    let now = 1_764_370_500u64;
    let expires_at = now.saturating_add(600);
    let exec_id = ExecutionId(B256::repeat_byte(0x11));
    let tx_digest = B256::repeat_byte(0x99);
    let prior_digest = B256::repeat_byte(0x88);
    let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;

    // 1. Missing store, missing boundary, expired approval, and unrelated tx hash fail closed.
    let (store, boundaries, claim_refs) = seed_recovery_claim_fixture(
        &dir.path().join("errors.redb"),
        4,
        exec_id,
        Some(prior_digest),
        now,
        expires_at,
    )?;
    let entry_ok = make_recovery_entry(
        exec_id,
        prior_digest,
        boundaries.clone(),
        claim_refs.clone(),
        now,
        expires_at,
    );
    if !matches!(
        collect_recovery_claim_batch(exec_id, &entry_ok, None, now),
        Err(ExecError::MissingBoundaryReservation { boundary_id }) if boundary_id == BoundaryId(1)
    ) {
        return Err(String::from(
            "missing store must return MissingBoundaryReservation",
        ));
    }

    let mut missing_refs = claim_refs.clone();
    if let (Some(first), Some(last)) = (missing_refs.first().copied(), missing_refs.last_mut()) {
        *last = first;
    }
    let entry_missing = make_recovery_entry(
        exec_id,
        prior_digest,
        boundaries.clone(),
        missing_refs,
        now,
        expires_at,
    );
    if !matches!(
        collect_recovery_claim_batch(exec_id, &entry_missing, Some(&store), now),
        Err(ExecError::MissingBoundaryReservation { boundary_id }) if boundary_id == BoundaryId(4)
    ) {
        return Err(String::from(
            "missing boundary ref must return MissingBoundaryReservation(4)",
        ));
    }

    if !matches!(
        collect_recovery_claim_batch(exec_id, &entry_ok, Some(&store), expires_at),
        Err(ExecError::InvalidBoundaryReservation { boundary_id, .. }) if boundary_id == BoundaryId(1)
    ) {
        return Err(String::from("expired boundary must fail closed"));
    }

    // 2. Replacement binding via `superseded_attempts` sets `has_unbound_replacement`.
    let mut entry_repl =
        make_recovery_entry(exec_id, tx_digest, boundaries, claim_refs, now, expires_at);
    if !matches!(
        collect_recovery_claim_batch(exec_id, &entry_repl, Some(&store), now),
        Err(ExecError::InvalidBoundaryReservation { boundary_id, .. }) if boundary_id == BoundaryId(1)
    ) {
        return Err(String::from("unrelated bound tx hash must fail closed"));
    }
    entry_repl
        .superseded_attempts
        .push(crate::journal::SupersededAttempt {
            tx_hash: prior_digest,
            kind: AttemptKind::Submit,
            max_fee_per_gas: 900_000_000,
            max_priority_fee_per_gas: 90_000_000,
        });
    let repl_batch = collect_recovery_claim_batch(exec_id, &entry_repl, Some(&store), now)
        .map_err(|e| format!("replacement batch: {e}"))?;
    if repl_batch.has_unbound || !repl_batch.has_unbound_replacement {
        return Err(String::from(
            "superseded attempt must set has_unbound_replacement",
        ));
    }

    // 3. Unbound claims set `has_unbound`.
    let (unbound_store, ub_bounds, ub_refs) = seed_recovery_claim_fixture(
        &dir.path().join("unbound.redb"),
        4,
        exec_id,
        None,
        now,
        expires_at,
    )?;
    let entry_ub = make_recovery_entry(exec_id, tx_digest, ub_bounds, ub_refs, now, expires_at);
    let ub_batch = collect_recovery_claim_batch(exec_id, &entry_ub, Some(&unbound_store), now)
        .map_err(|e| format!("unbound batch: {e}"))?;
    if !ub_batch.has_unbound || ub_batch.has_unbound_replacement {
        return Err(String::from("unbound claims must set has_unbound"));
    }
    Ok(())
}

fn collect_recovery_bundle_raw_txs(
    execution_id: ExecutionId,
    anchor: &JournalEntry,
    onchain_nonce: u64,
    entries: Vec<JournalEntry>,
) -> Result<Vec<Vec<u8>>, ExecError> {
    let expected_len = usize::try_from(anchor.total_bundle_txs).unwrap_or(0);
    if anchor.total_bundle_txs == 0 || entries.len() != expected_len {
        return Err(ExecError::JournalTransitionError {
            execution_id,
            tx_index: anchor.tx_index,
            detail: Cow::Borrowed(
                "incomplete bundle journal entries for crash-recovery claim binding",
            ),
        });
    }
    let mut raw_txs = Vec::with_capacity(expected_len);
    for (idx, row) in entries.into_iter().enumerate() {
        let expected_idx = u32::try_from(idx).unwrap_or(u32::MAX);
        if row.tx_index != expected_idx
            || row.schema_version < CURRENT_JOURNAL_SCHEMA_VERSION
            || row.total_bundle_txs != anchor.total_bundle_txs
            || row.chain != anchor.chain
            || row.sender != anchor.sender
            || row.wave != anchor.wave
            || row.required_boundaries != anchor.required_boundaries
            || row.boundary_claim_refs != anchor.boundary_claim_refs
            || row.state != TxJournalState::ReservedPendingBroadcast
        {
            return Err(ExecError::JournalTransitionError {
                execution_id,
                tx_index: row.tx_index,
                detail: Cow::Borrowed(
                    "bundle journal entries are non-contiguous, non-pending, or inconsistent for crash-recovery claim binding",
                ),
            });
        }
        if onchain_nonce > row.nonce {
            return Err(ExecError::JournalTransitionError {
                execution_id,
                tx_index: row.tx_index,
                detail: Cow::Borrowed(
                    "earlier bundle transaction nonce already surpassed onchain; refusing to bind unbound recovery claim",
                ),
            });
        }
        if row.raw_eip2718.is_empty() || keccak256(&row.raw_eip2718) != row.raw_tx_digest {
            return Err(ExecError::RlpDecodeError(Cow::Borrowed(
                "journaled raw_eip2718 missing or does not match raw_tx_digest during recovery binding",
            )));
        }
        raw_txs.push(row.raw_eip2718);
    }
    Ok(raw_txs)
}

fn extract_consistent_saga_claim_id(
    execution_id: ExecutionId,
    saga_id: B256,
    total_txs: u32,
    entries: &[JournalEntry],
) -> Result<B256, ExecError> {
    let mut bound_claim_id: Option<B256> = None;
    for (idx, entry) in entries.iter().enumerate() {
        let expected_idx = u32::try_from(idx).unwrap_or(u32::MAX);
        if entry.tx_index != expected_idx || entry.total_bundle_txs != total_txs {
            return Err(ExecError::JournalTransitionError {
                execution_id,
                tx_index: entry.tx_index,
                detail: Cow::Borrowed(
                    "non-contiguous tx_index or mismatched total_bundle_txs in ExecutionJournal",
                ),
            });
        }
        let Some(claim_ref) = entry
            .boundary_claim_refs
            .iter()
            .find(|claim| claim.saga_id == saga_id)
        else {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: entry
                    .required_boundaries
                    .first()
                    .copied()
                    .unwrap_or(BoundaryId(0)),
                detail: Cow::Borrowed(
                    "journaled destination transaction does not reference this saga_id",
                ),
            });
        };
        if let Some(prev_cid) = bound_claim_id
            && prev_cid != claim_ref.claim_id
        {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: claim_ref.boundary_id,
                detail: Cow::Borrowed(
                    "destination bundle envelopes disagree on persisted submission claim_id",
                ),
            });
        }
        bound_claim_id = Some(claim_ref.claim_id);
    }
    bound_claim_id.ok_or(ExecError::InvalidBoundaryReservation {
        boundary_id: BoundaryId(0),
        detail: Cow::Borrowed("missing persisted submission claim_id for saga settlement"),
    })
}

/// The persisted deadlines of `entry` have not passed. A cancel has none: it is only ever sent
/// after its approval expired (DD-42).
fn verify_entry_deadlines(entry: &JournalEntry, now_unix_secs: u64) -> Result<(), ExecError> {
    if entry
        .executable
        .as_ref()
        .is_some_and(|record| record.attempt == AttemptKind::Cancel)
    {
        return Ok(());
    }
    if now_unix_secs >= entry.bundle_expires_at_unix_secs {
        return Err(ExecError::CertificateExpired {
            now_unix_secs,
            expires_at_unix_secs: entry.bundle_expires_at_unix_secs,
        });
    }
    if now_unix_secs >= entry.approval_expires_at_unix_secs {
        return Err(ExecError::CertificateExpired {
            now_unix_secs,
            expires_at_unix_secs: entry.approval_expires_at_unix_secs,
        });
    }
    Ok(())
}

fn verify_envelopes_for_broadcast<'a>(
    auth: &BroadcastAuthorization<'_>,
    ticket: &VerifiedExecutionTicket,
    input: EnvelopeVerificationInput<'a>,
    fees: Eip1559FeeParams,
) -> Result<Vec<(&'a Bytes, B256)>, ExecError> {
    match input {
        EnvelopeVerificationInput::InProcessSigned(signed_txs) => {
            verify_in_process_signed_envelopes(auth, ticket, signed_txs, fees)
        }
        EnvelopeVerificationInput::ExternallySigned(raw_eip2718_txs) => {
            verify_all_signed_envelopes(auth, ticket, raw_eip2718_txs, fees)
        }
    }
}

fn verify_in_process_signed_envelopes<'a>(
    auth: &BroadcastAuthorization<'_>,
    ticket: &VerifiedExecutionTicket,
    signed_txs: &'a [SignedEip1559Tx],
    fees: Eip1559FeeParams,
) -> Result<Vec<(&'a Bytes, B256)>, ExecError> {
    if signed_txs.len() != auth.bundle.transactions.len() {
        return Err(ExecError::RlpDecodeError(Cow::Owned(format!(
            "signed tx count {} != sealed bundle tx count {}",
            signed_txs.len(),
            auth.bundle.transactions.len()
        ))));
    }

    let expected_chain_id = ticket.chain().chain_id().0;
    let expected_sender = ticket.sender();
    let mut verified = Vec::with_capacity(signed_txs.len());
    for (idx, (sealed, signed_tx)) in auth
        .bundle
        .transactions
        .iter()
        .zip(signed_txs.iter())
        .enumerate()
    {
        let tx_index = u32::try_from(idx)
            .map_err(|_| ExecError::IrValidation(hpm_execution_ir::IrError::CapacityExceeded))?;
        if signed_tx.sender != expected_sender {
            return Err(ExecError::SenderMismatch {
                expected: expected_sender,
                signer: signed_tx.sender,
            });
        }
        if signed_tx.tx.chain_id != expected_chain_id {
            return Err(ExecError::EnvelopeTampered {
                tx_index,
                field: "chain_id",
            });
        }
        if signed_tx.tx.nonce != sealed.nonce {
            return Err(ExecError::EnvelopeTampered {
                tx_index,
                field: "nonce",
            });
        }
        if signed_tx.tx.to != TxKind::Call(sealed.to) {
            return Err(ExecError::EnvelopeTampered {
                tx_index,
                field: "to",
            });
        }
        if signed_tx.tx.value != sealed.value {
            return Err(ExecError::EnvelopeTampered {
                tx_index,
                field: "value",
            });
        }
        if signed_tx.tx.input.as_ref() != sealed.data.as_ref() {
            return Err(ExecError::EnvelopeTampered {
                tx_index,
                field: "input",
            });
        }
        if signed_tx.tx.max_fee_per_gas != fees.max_fee_per_gas {
            return Err(ExecError::EnvelopeTampered {
                tx_index,
                field: "max_fee_per_gas",
            });
        }
        if signed_tx.tx.max_priority_fee_per_gas != fees.max_priority_fee_per_gas {
            return Err(ExecError::EnvelopeTampered {
                tx_index,
                field: "max_priority_fee_per_gas",
            });
        }
        if signed_tx.tx.gas_limit != fees.gas_limit {
            return Err(ExecError::EnvelopeTampered {
                tx_index,
                field: "gas_limit",
            });
        }
        if !signed_tx.tx.access_list.0.is_empty() {
            return Err(ExecError::EnvelopeTampered {
                tx_index,
                field: "access_list",
            });
        }
        if signed_tx.raw_eip2718.is_empty()
            || keccak256(signed_tx.raw_eip2718.as_ref()) != signed_tx.tx_hash
        {
            return Err(ExecError::RlpDecodeError(Cow::Borrowed(
                "in-process signed raw EIP-2718 buffer empty or disagreed with tx_hash",
            )));
        }
        verified.push((&signed_tx.raw_eip2718, signed_tx.tx_hash));
    }
    Ok(verified)
}

/// Minimum externally signed bundle length before parallelizing pure-Rust `k256` ECDSA
/// public-key recovery across scoped worker threads (`verify_all_signed_envelopes`).
const PARALLEL_ENVELOPE_VERIFY_MIN_TXS: usize = 8;
/// Minimum transactions per worker thread so thread-spawn overhead never outweighs
/// pure-Rust `k256` ECDSA recovery work.
const PARALLEL_ENVELOPE_VERIFY_MIN_PER_WORKER: usize = 4;
/// Upper bound on scoped verification worker threads to avoid oversubscription on
/// high-core hosts while delivering near-linear multi-core speedup.
const PARALLEL_ENVELOPE_VERIFY_MAX_WORKERS: usize = 8;

fn verify_signed_envelope_slice<'a>(
    sealed_slice: &[SealedTxEnvelope],
    raw_slice: &'a [Bytes],
    base_idx: usize,
    chain: Chain,
    sender: Address,
    fees: Eip1559FeeParams,
) -> Result<Vec<(&'a Bytes, B256)>, ExecError> {
    let mut verified = Vec::with_capacity(raw_slice.len());
    for (offset, (sealed, raw_bytes)) in sealed_slice.iter().zip(raw_slice.iter()).enumerate() {
        let idx = base_idx.saturating_add(offset);
        let tx_index = u32::try_from(idx)
            .map_err(|_| ExecError::IrValidation(hpm_execution_ir::IrError::CapacityExceeded))?;
        let tx_hash = verify_signed_tx_matches_sealed(
            raw_bytes.as_ref(),
            tx_index,
            chain,
            sender,
            sealed,
            fees,
        )?;
        verified.push((raw_bytes, tx_hash));
    }
    Ok(verified)
}

fn verify_all_signed_envelopes<'a>(
    auth: &BroadcastAuthorization<'_>,
    ticket: &VerifiedExecutionTicket,
    raw_eip2718_txs: &'a [Bytes],
    fees: Eip1559FeeParams,
) -> Result<Vec<(&'a Bytes, B256)>, ExecError> {
    verify_signed_envelopes_parallel(
        &auth.bundle.transactions,
        raw_eip2718_txs,
        ticket.chain(),
        ticket.sender(),
        fees,
    )
}

fn verify_signed_envelopes_parallel<'a>(
    sealed_txs: &[SealedTxEnvelope],
    raw_eip2718_txs: &'a [Bytes],
    chain: Chain,
    sender: Address,
    fees: Eip1559FeeParams,
) -> Result<Vec<(&'a Bytes, B256)>, ExecError> {
    let len = raw_eip2718_txs.len();
    if len != sealed_txs.len() {
        return Err(ExecError::RlpDecodeError(Cow::Owned(format!(
            "signed tx count {len} != sealed bundle tx count {}",
            sealed_txs.len()
        ))));
    }

    let workers = if len >= PARALLEL_ENVELOPE_VERIFY_MIN_TXS {
        std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(len / PARALLEL_ENVELOPE_VERIFY_MIN_PER_WORKER)
            .clamp(1, PARALLEL_ENVELOPE_VERIFY_MAX_WORKERS)
    } else {
        1
    };

    if workers <= 1 {
        return verify_signed_envelope_slice(sealed_txs, raw_eip2718_txs, 0, chain, sender, fees);
    }

    let chunk_size = len.div_ceil(workers);
    let mut sealed_chunks = sealed_txs.chunks(chunk_size);
    let mut raw_chunks = raw_eip2718_txs.chunks(chunk_size);
    let Some(first_sealed) = sealed_chunks.next() else {
        return Ok(Vec::new());
    };
    let Some(first_raw) = raw_chunks.next() else {
        return Ok(Vec::new());
    };

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers.saturating_sub(1));
        let mut base_idx = first_sealed.len();
        for (sealed_chunk, raw_chunk) in sealed_chunks.zip(raw_chunks) {
            let chunk_base = base_idx;
            base_idx = base_idx.saturating_add(sealed_chunk.len());
            handles.push(scope.spawn(move || {
                verify_signed_envelope_slice(
                    sealed_chunk,
                    raw_chunk,
                    chunk_base,
                    chain,
                    sender,
                    fees,
                )
            }));
        }

        // Run chunk 0 on the calling thread and reduce strictly in ascending chunk order so the
        // lowest-index failure always surfaces first (100% sequential error-precedence parity).
        let first_res =
            verify_signed_envelope_slice(first_sealed, first_raw, 0, chain, sender, fees);
        let mut tail_results = Vec::with_capacity(handles.len());
        for handle in handles {
            let joined = handle.join().map_err(|_| {
                ExecError::SignerError(Cow::Borrowed(
                    "signed envelope verification worker thread panicked",
                ))
            })?;
            tail_results.push(joined);
        }

        let mut verified = Vec::with_capacity(len);
        verified.extend(first_res?);
        for chunk_res in tail_results {
            verified.extend(chunk_res?);
        }
        Ok(verified)
    })
}

#[cfg(test)]
mod concurrent_receipt_tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::time::Duration;

    use alloy_primitives::{Address, B256, Bytes, U256, address, keccak256};
    use hpm_domain::{BlockRef, Chain, ExecutableId, IntentId, RunId};
    use hpm_execution_ir::model::{
        ApprovedExecutable, Envelope, EoaTx, FeeCeiling, GateCertificate, IntentIndex,
        PlanApproval, SealedExecutable,
    };
    use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode};
    use serde_json::{Value, json};
    use tempfile::TempDir;
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;
    use url::Url;

    use super::{BroadcastClock, Broadcaster, ReconciliationOutcome};
    use crate::error::ExecError;
    use crate::gate::{verify_executable_gate, verify_reprice};
    use crate::journal::{ExecutionJournal, LeaseStatus, executable_row};
    use crate::signer::{ExecutionSigner, LocalPrivateKeySigner, TxFees, sign_eoa_executable};

    const TEST_NOW: u64 = 1_795_876_200;
    const TEST_EXPIRES: u64 = TEST_NOW + 3_600;
    const TEST_BLOCK_NUM: u64 = 26_515_168;

    #[derive(Default)]
    struct MockState {
        confirmed_hash: Option<B256>,
        error_hash: Option<B256>,
        sender: Address,
        delay_ms: u64,
    }

    struct MockRpc {
        url: Url,
        state: Arc<Mutex<MockState>>,
        receipt_calls: Arc<AtomicUsize>,
        block_calls: Arc<AtomicUsize>,
        max_in_flight: Arc<AtomicUsize>,
        server: tokio::task::JoinHandle<()>,
    }

    #[expect(
        clippy::too_many_lines,
        reason = "in-process HTTP/1.1 JSON-RPC mock server verifying concurrent multi-attempt reconciliation"
    )]
    async fn spawn_broadcaster_mock(block_hash: B256) -> MockRpc {
        let state = Arc::new(Mutex::new(MockState::default()));
        let receipt_calls = Arc::new(AtomicUsize::new(0));
        let block_calls = Arc::new(AtomicUsize::new(0));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind broadcaster mock rpc");
        let port = listener.local_addr().expect("local addr").port();

        let st_srv = Arc::clone(&state);
        let rc_srv = Arc::clone(&receipt_calls);
        let bc_srv = Arc::clone(&block_calls);
        let if_srv = Arc::clone(&in_flight);
        let mf_srv = Arc::clone(&max_in_flight);

        let block_hash_hex = format!("{block_hash:#x}");
        let block_num_hex = format!("{TEST_BLOCK_NUM:#x}");
        let logs_bloom = format!("0x{}", "00".repeat(256));

        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = Arc::clone(&st_srv);
                let rc = Arc::clone(&rc_srv);
                let bc = Arc::clone(&bc_srv);
                let in_fl = Arc::clone(&if_srv);
                let max_fl = Arc::clone(&mf_srv);
                let hash_hex = block_hash_hex.clone();
                let height_hex = block_num_hex.clone();
                let bloom = logs_bloom.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    loop {
                        let mut content_len = 0_usize;
                        loop {
                            let mut line = String::new();
                            let Ok(n) = reader.read_line(&mut line).await else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            if line == "\r\n" || line == "\n" {
                                break;
                            }
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse::<usize>().unwrap_or(0);
                            }
                        }
                        let mut body = vec![0_u8; content_len];
                        if reader.read_exact(&mut body).await.is_err() {
                            return;
                        }
                        let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                        let id = req.get("id").cloned().unwrap_or_else(|| json!(1));
                        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                        let resp_val = match method {
                            "eth_sendRawTransaction" => {
                                let raw = req
                                    .get("params")
                                    .and_then(Value::as_array)
                                    .and_then(|arr| arr.first())
                                    .and_then(Value::as_str)
                                    .unwrap_or("0x");
                                let bytes =
                                    hex::decode(raw.trim_start_matches("0x")).unwrap_or_default();
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": format!("{:#x}", keccak256(&bytes))
                                })
                            }
                            "eth_getTransactionReceipt" => {
                                let _ = rc.fetch_add(1, Ordering::SeqCst);
                                let cur = in_fl.fetch_add(1, Ordering::SeqCst).saturating_add(1);
                                let _ = max_fl.fetch_max(cur, Ordering::SeqCst);
                                let (confirmed, err_hash, sender, delay) = {
                                    let guard = st.lock().await;
                                    (
                                        guard.confirmed_hash,
                                        guard.error_hash,
                                        guard.sender,
                                        guard.delay_ms,
                                    )
                                };
                                if delay > 0 {
                                    tokio::time::sleep(Duration::from_millis(delay)).await;
                                }
                                let _ = in_fl.fetch_sub(1, Ordering::SeqCst);
                                let req_hash = req
                                    .get("params")
                                    .and_then(Value::as_array)
                                    .and_then(|arr| arr.first())
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .parse::<B256>()
                                    .unwrap_or(B256::ZERO);
                                if err_hash == Some(req_hash) {
                                    json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "error": { "code": -32000, "message": "injected receipt error" }
                                    })
                                } else if confirmed == Some(req_hash) {
                                    json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "result": {
                                            "transactionHash": format!("{req_hash:#x}"),
                                            "transactionIndex": "0x0",
                                            "blockHash": hash_hex,
                                            "blockNumber": height_hex,
                                            "from": format!("{sender:#x}"),
                                            "to": "0x00000000000000000000000000000000000000a1",
                                            "cumulativeGasUsed": "0x5208",
                                            "effectiveGasPrice": "0x3b9aca00",
                                            "gasUsed": "0x5208",
                                            "contractAddress": null,
                                            "logs": [],
                                            "logsBloom": bloom,
                                            "status": "0x1",
                                            "type": "0x2"
                                        }
                                    })
                                } else {
                                    json!({ "jsonrpc": "2.0", "id": id, "result": null })
                                }
                            }
                            "eth_getBlockByHash" | "eth_getBlockByNumber" => {
                                let _ = bc.fetch_add(1, Ordering::SeqCst);
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {
                                        "number": height_hex,
                                        "hash": hash_hex,
                                        "parentHash": format!("{:#x}", B256::repeat_byte(0x10)),
                                        "nonce": "0x0000000000000000",
                                        "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                                        "logsBloom": bloom,
                                        "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                                        "stateRoot": "0x0000000000000000000000000000000000000000000000000000000000000000",
                                        "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                                        "miner": "0x0000000000000000000000000000000000000000",
                                        "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
                                        "difficulty": "0x0",
                                        "extraData": "0x",
                                        "gasLimit": "0x1c9c380",
                                        "gasUsed": "0x5208",
                                        "timestamp": format!("{TEST_NOW:#x}"),
                                        "baseFeePerGas": "0x3b9aca00",
                                        "transactions": [],
                                        "uncles": []
                                    }
                                })
                            }
                            _ => json!({ "jsonrpc": "2.0", "id": id, "result": null }),
                        };
                        let resp_bytes = resp_val.to_string();
                        let http = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{resp_bytes}",
                            resp_bytes.len()
                        );
                        if reader.get_mut().write_all(http.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });

        MockRpc {
            url: Url::parse(&format!("http://127.0.0.1:{port}")).expect("mock url"),
            state,
            receipt_calls,
            block_calls,
            max_in_flight,
            server,
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "sets up a real journaled executable with N fee-bump attempts for concurrent reconciliation tests"
    )]
    async fn setup_multi_attempt_broadcaster(
        url: &Url,
        attempts: usize,
    ) -> (TempDir, Broadcaster, ExecutableId, Address, Vec<B256>) {
        let dir = TempDir::new().expect("tempdir");
        let cfg = ErpcConfig::from_endpoints(
            BTreeMap::from([(Chain::Base, url.clone())]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::AllowLocalForkPath,
        )
        .expect("erpc cfg");
        let erpc = ErpcClient::new(cfg).expect("erpc client");
        let journal =
            ExecutionJournal::open(dir.path().join("journal.redb")).expect("open journal");
        let clock = Arc::new(AtomicU64::new(TEST_NOW));
        let broadcaster =
            Broadcaster::with_clock(erpc, journal, BroadcastClock::Deterministic(clock))
                .expect("broadcaster");

        let mut raw_key = [0x42_u8; 32];
        let signer = ExecutionSigner::LocalPrivateKey(
            LocalPrivateKeySigner::from_zeroized_bytes(&mut raw_key).expect("signer"),
        );
        let intent_id = IntentId(B256::repeat_byte(0x77));
        let exe = SealedExecutable {
            id: ExecutableId(keccak256([u8::try_from(attempts).expect("small attempts")])),
            step: 0,
            chain: Chain::Base,
            envelope: Envelope::Eoa(EoaTx {
                from: signer.address(),
                nonce: 9,
                to: address!("00000000000000000000000000000000000000a1"),
                value: U256::ZERO,
                data: Bytes::from_static(&[0x09, 0x5e, 0xa7, 0xb3, 0x2a]),
            }),
            bounds: Vec::new(),
            code_pins: Vec::new(),
            gas_ceiling: 180_000,
            deadline: TEST_EXPIRES,
            verify: Vec::new(),
            intents: vec![IntentIndex(0)],
        };
        let approval = PlanApproval {
            intent_id,
            executables: vec![ApprovedExecutable {
                id: exe.id,
                gas_ceiling: exe.gas_ceiling,
            }],
            fee_ceilings: BTreeMap::from([(
                Chain::Base,
                FeeCeiling {
                    max_fee_per_gas: 100_000_000_000_000,
                    max_priority_fee_per_gas: 10_000_000_000_000,
                },
            )]),
            cancel_fee_ceilings: BTreeMap::from([(
                Chain::Base,
                FeeCeiling {
                    max_fee_per_gas: 200_000_000_000_000,
                    max_priority_fee_per_gas: 20_000_000_000_000,
                },
            )]),
            expires_at_unix: TEST_EXPIRES,
            digest: RunId(B256::repeat_byte(0xa9)),
        };

        let mut max_fee: u128 = 2_000_000_000;
        let mut prio_fee: u128 = 1_000_000;
        let original = sign_eoa_executable(
            &signer,
            &exe,
            &TxFees {
                max_fee_per_gas: max_fee,
                max_priority_fee_per_gas: prio_fee,
            },
            180_000,
        )
        .expect("sign original");
        let cert = GateCertificate {
            executable: exe.id,
            intent: intent_id,
            plan_block: BlockRef {
                chain: Chain::Base,
                number: 100,
                hash: B256::repeat_byte(0x11),
                parent_hash: B256::repeat_byte(0x10),
                state_root: B256::repeat_byte(0x12),
                timestamp: TEST_NOW.saturating_sub(30),
            },
            gate_block: BlockRef {
                chain: Chain::Base,
                number: 110,
                hash: B256::repeat_byte(0x13),
                parent_hash: B256::repeat_byte(0x11),
                state_root: B256::repeat_byte(0x14),
                timestamp: TEST_NOW.saturating_sub(10),
            },
            signed_tx_hash: Some(original.tx_hash()),
            gas_used: 150_000,
            outcome_digest: B256::repeat_byte(0x0d),
        };
        let auth = verify_executable_gate(
            &approval,
            &exe,
            &cert,
            broadcaster.journal(),
            TEST_NOW,
            &original,
        )
        .expect("verify initial gate");
        let mut attempt_hashes_oldest_first = Vec::with_capacity(attempts);
        attempt_hashes_oldest_first.push(original.tx_hash());
        let _ = broadcaster
            .submit_executable(&auth, original)
            .await
            .expect("submit original");

        for step in 1..attempts {
            max_fee = max_fee
                .saturating_mul(12)
                .checked_div(10)
                .unwrap_or(max_fee)
                .saturating_add(1);
            prio_fee = prio_fee
                .saturating_mul(12)
                .checked_div(10)
                .unwrap_or(prio_fee)
                .saturating_add(1);
            let bumped = sign_eoa_executable(
                &signer,
                &exe,
                &TxFees {
                    max_fee_per_gas: max_fee,
                    max_priority_fee_per_gas: prio_fee,
                },
                180_000,
            )
            .expect("sign bumped");
            let rep_auth = verify_reprice(
                &approval,
                &exe,
                broadcaster.journal(),
                TEST_NOW.saturating_add(u64::try_from(step).expect("small step")),
                &bumped,
            )
            .expect("verify reprice");
            attempt_hashes_oldest_first.push(bumped.tx_hash());
            let _ = broadcaster
                .submit_replacement(&rep_auth, bumped)
                .await
                .expect("submit replacement");
        }

        (
            dir,
            broadcaster,
            exe.id,
            signer.address(),
            attempt_hashes_oldest_first,
        )
    }

    #[tokio::test]
    async fn reconcile_unconfirmed_entry_confirms_oldest_of_16_attempts_concurrently() {
        let block_hash = B256::repeat_byte(0xab);
        let mock = spawn_broadcaster_mock(block_hash).await;
        let (_dir, broadcaster, executable_id, sender, hashes_oldest_first) =
            setup_multi_attempt_broadcaster(&mock.url, 16).await;
        let oldest = *hashes_oldest_first.first().expect("oldest attempt hash");

        {
            let mut guard = mock.state.lock().await;
            guard.sender = sender;
            guard.confirmed_hash = Some(oldest);
            guard.delay_ms = 15;
        }
        mock.receipt_calls.store(0, Ordering::SeqCst);
        mock.block_calls.store(0, Ordering::SeqCst);
        mock.max_in_flight.store(0, Ordering::SeqCst);

        let (row_execution_id, tx_idx) = executable_row(executable_id);
        let outcome = broadcaster
            .reconcile_journal_entry(row_execution_id, tx_idx, TEST_NOW.saturating_add(60))
            .await
            .expect("reconcile oldest of 16 attempts");
        assert_eq!(
            outcome,
            ReconciliationOutcome::Confirmed {
                tx_hash: oldest,
                block_hash,
                block_number: TEST_BLOCK_NUM,
                evm_succeeded: true,
                logs: Vec::new(),
            },
            "oldest of 16 fee-bump attempts must confirm cleanly"
        );
        assert_eq!(
            mock.receipt_calls.load(Ordering::SeqCst),
            16,
            "reconcile must probe all 16 attempts"
        );
        assert_eq!(
            mock.block_calls.load(Ordering::SeqCst),
            2,
            "canonical block verification must run strictly once for the matched receipt"
        );
        assert!(
            mock.max_in_flight.load(Ordering::SeqCst) >= 8,
            "16 attempt receipt probes must execute concurrently in one wave"
        );
        let lease = broadcaster
            .journal()
            .load_nonce_lease(Chain::Base, sender, 9)
            .expect("load lease")
            .expect("lease exists");
        assert_eq!(
            lease.status,
            LeaseStatus::ReleasedConfirmed,
            "confirmed reconciliation must release the nonce lease"
        );
        mock.server.abort();
    }

    #[tokio::test]
    async fn ensure_no_attempt_has_receipt_enforces_receipt_block_and_error_precedence() {
        let block_hash = B256::repeat_byte(0xcd);
        let mock = spawn_broadcaster_mock(block_hash).await;
        let (_dir, broadcaster, executable_id, sender, hashes_oldest_first) =
            setup_multi_attempt_broadcaster(&mock.url, 4).await;
        let oldest = *hashes_oldest_first.first().expect("oldest hash");
        let newest = *hashes_oldest_first.last().expect("newest hash");
        let (row_execution_id, tx_idx) = executable_row(executable_id);
        let entry = broadcaster
            .journal()
            .load_entry(row_execution_id, tx_idx)
            .expect("load entry")
            .expect("entry exists");

        // 1. No receipt on any attempt -> Ok(()).
        broadcaster
            .ensure_no_attempt_has_receipt(&entry)
            .await
            .expect("no receipts allows resuming");

        // 2. Oldest superseded attempt has canonical receipt -> rejected with JournalTransitionError.
        {
            let mut guard = mock.state.lock().await;
            guard.sender = sender;
            guard.confirmed_hash = Some(oldest);
        }
        let has_receipt = broadcaster
            .ensure_no_attempt_has_receipt(&entry)
            .await
            .expect_err("superseded receipt must block resume");
        assert!(
            matches!(has_receipt, ExecError::JournalTransitionError { .. }),
            "expected JournalTransitionError when older attempt confirmed, got {has_receipt:?}"
        );

        // 3. Newest attempt errors while oldest attempt has receipt -> RPC error surfaces first!
        {
            let mut guard = mock.state.lock().await;
            guard.error_hash = Some(newest);
        }
        let err_first = broadcaster
            .ensure_no_attempt_has_receipt(&entry)
            .await
            .expect_err("newest attempt RPC error must surface before older attempt receipt");
        assert!(
            matches!(err_first, ExecError::Rpc(_)),
            "expected ExecError::Rpc from newest attempt error, got {err_first:?}"
        );
        mock.server.abort();
    }

    #[expect(
        clippy::too_many_lines,
        reason = "in-process HTTP/1.1 JSON-RPC batch mock server for 4-chain concurrent reconciliation tests"
    )]
    async fn spawn_chain_batch_mock(
        block_hash: B256,
        sender: Address,
        confirmed_hash: Arc<Mutex<Option<B256>>>,
        force_error: Arc<std::sync::atomic::AtomicBool>,
        delay_ms: Arc<AtomicU64>,
        shared_in_flight: Arc<AtomicUsize>,
        shared_max_in_flight: Arc<AtomicUsize>,
    ) -> (Url, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind multi-chain mock rpc");
        let port = listener.local_addr().expect("local addr").port();
        let hash_hex = format!("{block_hash:#x}");
        let height_hex = format!("{TEST_BLOCK_NUM:#x}");
        let bloom = format!("0x{}", "00".repeat(256));

        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let in_fl = Arc::clone(&shared_in_flight);
                let max_fl = Arc::clone(&shared_max_in_flight);
                let conf_slot = Arc::clone(&confirmed_hash);
                let err_flag = Arc::clone(&force_error);
                let delay_slot = Arc::clone(&delay_ms);
                let hash_hex = hash_hex.clone();
                let height_hex = height_hex.clone();
                let bloom = bloom.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    loop {
                        let mut content_len = 0_usize;
                        loop {
                            let mut line = String::new();
                            let Ok(n) = reader.read_line(&mut line).await else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            if line == "\r\n" || line == "\n" {
                                break;
                            }
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse::<usize>().unwrap_or(0);
                            }
                        }
                        let mut body = vec![0_u8; content_len];
                        if reader.read_exact(&mut body).await.is_err() {
                            return;
                        }
                        let cur = in_fl.fetch_add(1, Ordering::SeqCst).saturating_add(1);
                        let _ = max_fl.fetch_max(cur, Ordering::SeqCst);
                        let d_ms = delay_slot.load(Ordering::SeqCst);
                        if d_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(d_ms)).await;
                        }
                        let _ = in_fl.fetch_sub(1, Ordering::SeqCst);

                        let confirmed_val = *conf_slot.lock().await;
                        let inject_err = err_flag.load(Ordering::SeqCst);
                        let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                        let handle_one = |req: &Value| -> Value {
                            let id = req.get("id").cloned().unwrap_or_else(|| json!(1));
                            let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                            if method == "eth_sendRawTransaction" {
                                let raw = req
                                    .get("params")
                                    .and_then(Value::as_array)
                                    .and_then(|arr| arr.first())
                                    .and_then(Value::as_str)
                                    .unwrap_or("0x");
                                let raw_bytes =
                                    hex::decode(raw.trim_start_matches("0x")).unwrap_or_default();
                                return json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": format!("{:#x}", keccak256(&raw_bytes))
                                });
                            }
                            if inject_err {
                                return json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "error": { "code": -32000, "message": "injected chain rpc error" }
                                });
                            }
                            match method {
                                "eth_getTransactionReceipt" => {
                                    let req_hash = req
                                        .get("params")
                                        .and_then(Value::as_array)
                                        .and_then(|arr| arr.first())
                                        .and_then(Value::as_str)
                                        .unwrap_or("")
                                        .parse::<B256>()
                                        .unwrap_or(B256::ZERO);
                                    if confirmed_val == Some(req_hash) {
                                        json!({
                                            "jsonrpc": "2.0",
                                            "id": id,
                                            "result": {
                                                "transactionHash": format!("{req_hash:#x}"),
                                                "transactionIndex": "0x0",
                                                "blockHash": hash_hex,
                                                "blockNumber": height_hex,
                                                "from": format!("{sender:#x}"),
                                                "to": "0x00000000000000000000000000000000000000a1",
                                                "cumulativeGasUsed": "0x5208",
                                                "effectiveGasPrice": "0x3b9aca00",
                                                "gasUsed": "0x5208",
                                                "contractAddress": null,
                                                "logs": [],
                                                "logsBloom": bloom,
                                                "status": "0x1",
                                                "type": "0x2"
                                            }
                                        })
                                    } else {
                                        json!({ "jsonrpc": "2.0", "id": id, "result": null })
                                    }
                                }
                                "eth_getBlockByHash" | "eth_getBlockByNumber" => json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {
                                        "number": height_hex,
                                        "hash": hash_hex,
                                        "parentHash": format!("{:#x}", B256::repeat_byte(0x10)),
                                        "nonce": "0x0000000000000000",
                                        "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                                        "logsBloom": bloom,
                                        "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                                        "stateRoot": "0x0000000000000000000000000000000000000000000000000000000000000000",
                                        "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                                        "miner": "0x0000000000000000000000000000000000000000",
                                        "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
                                        "difficulty": "0x0",
                                        "extraData": "0x",
                                        "gasLimit": "0x1c9c380",
                                        "gasUsed": "0x5208",
                                        "timestamp": format!("{TEST_NOW:#x}"),
                                        "baseFeePerGas": "0x3b9aca00",
                                        "transactions": [],
                                        "uncles": []
                                    }
                                }),
                                "eth_getTransactionCount" => json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": "0x0"
                                }),
                                _ => json!({ "jsonrpc": "2.0", "id": id, "result": null }),
                            }
                        };
                        let resp_val = match parsed {
                            Value::Array(items) => {
                                Value::Array(items.iter().map(handle_one).collect())
                            }
                            other => handle_one(&other),
                        };
                        let resp_bytes = resp_val.to_string();
                        let http = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{resp_bytes}",
                            resp_bytes.len()
                        );
                        if reader.get_mut().write_all(http.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (
            Url::parse(&format!("http://127.0.0.1:{port}")).expect("mock url"),
            server,
        )
    }

    async fn submit_journaled_chain_tx(
        broadcaster: &Broadcaster,
        wallet: &ExecutionSigner,
        chain: Chain,
        tag_byte: u8,
        nonce: u64,
        block_hash: B256,
    ) -> ((hpm_domain::ExecutionId, u32), B256) {
        let exe = SealedExecutable {
            id: ExecutableId(keccak256([tag_byte])),
            step: 0,
            chain,
            envelope: Envelope::Eoa(EoaTx {
                from: wallet.address(),
                nonce,
                to: address!("00000000000000000000000000000000000000a1"),
                value: U256::ZERO,
                data: Bytes::from_static(&[0x09, 0x5e, 0xa7, 0xb3, 0x2a]),
            }),
            bounds: Vec::new(),
            code_pins: Vec::new(),
            gas_ceiling: 180_000,
            deadline: TEST_EXPIRES,
            verify: Vec::new(),
            intents: vec![IntentIndex(0)],
        };
        let approval = PlanApproval {
            intent_id: IntentId(B256::repeat_byte(tag_byte)),
            executables: vec![ApprovedExecutable {
                id: exe.id,
                gas_ceiling: exe.gas_ceiling,
            }],
            fee_ceilings: BTreeMap::from([(
                chain,
                FeeCeiling {
                    max_fee_per_gas: 100_000_000_000_000,
                    max_priority_fee_per_gas: 10_000_000_000_000,
                },
            )]),
            cancel_fee_ceilings: BTreeMap::from([(
                chain,
                FeeCeiling {
                    max_fee_per_gas: 200_000_000_000_000,
                    max_priority_fee_per_gas: 20_000_000_000_000,
                },
            )]),
            expires_at_unix: TEST_EXPIRES,
            digest: RunId(B256::repeat_byte(tag_byte)),
        };
        let env = sign_eoa_executable(
            wallet,
            &exe,
            &TxFees {
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 1_000_000,
            },
            120_000,
        )
        .expect("sign exe");
        let tx_hash = env.tx_hash();
        let cert = GateCertificate {
            executable: exe.id,
            intent: approval.intent_id,
            plan_block: BlockRef {
                chain,
                number: TEST_BLOCK_NUM.saturating_sub(1),
                hash: B256::repeat_byte(0x10),
                parent_hash: B256::repeat_byte(0x0f),
                state_root: B256::ZERO,
                timestamp: TEST_NOW.saturating_sub(12),
            },
            gate_block: BlockRef {
                chain,
                number: TEST_BLOCK_NUM,
                hash: block_hash,
                parent_hash: B256::repeat_byte(0x10),
                state_root: B256::ZERO,
                timestamp: TEST_NOW,
            },
            signed_tx_hash: Some(tx_hash),
            gas_used: 90_000,
            outcome_digest: B256::repeat_byte(0x0d),
        };
        let auth = verify_executable_gate(
            &approval,
            &exe,
            &cert,
            broadcaster.journal(),
            TEST_NOW,
            &env,
        )
        .expect("gate");
        let _ = broadcaster
            .submit_executable(&auth, env)
            .await
            .expect("submit");
        (executable_row(exe.id), tx_hash)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "verifies 4-chain concurrent RPC reconciliation, input-slot preservation, canonical Chain error precedence, and zero partial journal mutations"
    )]
    #[tokio::test]
    async fn reconcile_journal_entries_batch_runs_all_four_chains_concurrently_and_preserves_chain_error_precedence()
     {
        use std::sync::atomic::AtomicBool;

        use crate::journal::TxJournalState;

        let mut raw_key = [0x42_u8; 32];
        let wallet = ExecutionSigner::LocalPrivateKey(
            LocalPrivateKeySigner::from_zeroized_bytes(&mut raw_key).expect("wallet"),
        );
        let sender = wallet.address();
        let chains = [
            (Chain::EthereumMainnet, B256::repeat_byte(0x11), 0x11_u8),
            (Chain::Base, B256::repeat_byte(0x22), 0x22_u8),
            (Chain::Optimism, B256::repeat_byte(0x33), 0x33_u8),
            (Chain::ArbitrumOne, B256::repeat_byte(0x44), 0x44_u8),
        ];

        // 1. Happy path: all 4 chains reconcile concurrently in one wave.
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let mut endpoints = BTreeMap::new();
        let mut handles = Vec::new();
        let mut conf_slots = Vec::new();
        let mut delay_slots = Vec::new();
        for &(chain, block_hash, _) in &chains {
            let conf_slot = Arc::new(Mutex::new(None));
            let err_flag = Arc::new(AtomicBool::new(false));
            let delay_slot = Arc::new(AtomicU64::new(0));
            let (url, h) = spawn_chain_batch_mock(
                block_hash,
                sender,
                Arc::clone(&conf_slot),
                err_flag,
                Arc::clone(&delay_slot),
                Arc::clone(&in_flight),
                Arc::clone(&max_in_flight),
            )
            .await;
            endpoints.insert(chain, url);
            handles.push(h);
            conf_slots.push(conf_slot);
            delay_slots.push(delay_slot);
        }

        let dir = TempDir::new().expect("tempdir");
        let cfg = ErpcConfig::from_endpoints(
            endpoints,
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::AllowLocalForkPath,
        )
        .expect("erpc cfg");
        let erpc = ErpcClient::new(cfg).expect("erpc");
        let journal =
            ExecutionJournal::open(dir.path().join("journal.redb")).expect("open journal");
        let broadcaster = Broadcaster::with_clock(
            erpc,
            journal,
            BroadcastClock::Deterministic(Arc::new(AtomicU64::new(TEST_NOW))),
        )
        .expect("broadcaster");

        let mut targets = Vec::new();
        let mut tx_hashes = Vec::new();
        for (i, &(chain, block_hash, tag_byte)) in chains.iter().enumerate() {
            let (entry_key, tx_hash) = submit_journaled_chain_tx(
                &broadcaster,
                &wallet,
                chain,
                tag_byte,
                u64::try_from(i).expect("nonce"),
                block_hash,
            )
            .await;
            if chain != Chain::Optimism {
                *conf_slots.get(i).expect("conf slot").lock().await = Some(tx_hash);
            }
            targets.push(entry_key);
            tx_hashes.push(tx_hash);
        }

        max_in_flight.store(0, Ordering::SeqCst);
        for d in &delay_slots {
            d.store(25, Ordering::SeqCst);
        }

        // Pass in reverse chain order to also prove exact input-slot preservation!
        let reversed_targets: Vec<(hpm_domain::ExecutionId, u32)> =
            targets.iter().copied().rev().collect();
        let outcomes = broadcaster
            .reconcile_journal_entries_batch(&reversed_targets, TEST_NOW.saturating_add(30))
            .await
            .expect("reconcile all 4 chains");

        assert!(
            max_in_flight.load(Ordering::SeqCst) >= 4,
            "all 4 chains must execute RPC reconciliation concurrently (max_in_flight={})",
            max_in_flight.load(Ordering::SeqCst)
        );
        assert_eq!(outcomes.len(), 4);
        assert!(
            matches!(outcomes.first(), Some(ReconciliationOutcome::Confirmed { tx_hash, .. }) if Some(tx_hash) == tx_hashes.get(3))
        );
        assert!(matches!(
            outcomes.get(1),
            Some(ReconciliationOutcome::StillPending { .. })
        ));
        assert!(
            matches!(outcomes.get(2), Some(ReconciliationOutcome::Confirmed { tx_hash, .. }) if Some(tx_hash) == tx_hashes.get(1))
        );
        assert!(
            matches!(outcomes.get(3), Some(ReconciliationOutcome::Confirmed { tx_hash, .. }) if Some(tx_hash) == tx_hashes.first())
        );
        for h in handles {
            h.abort();
        }

        // 2. Error-precedence & zero-partial-journal-write check: Base and ArbitrumOne BOTH fail
        //    simultaneously while EthereumMainnet succeeds -> Base error must surface strictly
        //    before ArbitrumOne and EthereumMainnet row must stay Broadcasted!
        let err_in_flight = Arc::new(AtomicUsize::new(0));
        let err_max_in_flight = Arc::new(AtomicUsize::new(0));
        let mut err_endpoints = BTreeMap::new();
        let mut err_handles = Vec::new();
        let mut err_conf_slots = Vec::new();
        let mut err_flags = Vec::new();
        let mut err_delays = Vec::new();
        for &(chain, block_hash, _) in &chains {
            let conf_slot = Arc::new(Mutex::new(None));
            let err_flag = Arc::new(AtomicBool::new(false));
            let delay_slot = Arc::new(AtomicU64::new(0));
            let (url, h) = spawn_chain_batch_mock(
                block_hash,
                sender,
                Arc::clone(&conf_slot),
                Arc::clone(&err_flag),
                Arc::clone(&delay_slot),
                Arc::clone(&err_in_flight),
                Arc::clone(&err_max_in_flight),
            )
            .await;
            err_endpoints.insert(chain, url);
            err_handles.push(h);
            err_conf_slots.push(conf_slot);
            err_flags.push(err_flag);
            err_delays.push(delay_slot);
        }

        let err_dir = TempDir::new().expect("err tempdir");
        let err_erpc = ErpcClient::new(
            ErpcConfig::from_endpoints(
                err_endpoints,
                ErpcEndpointPolicy::LoopbackOrClusterInternal,
                PathValidationMode::AllowLocalForkPath,
            )
            .expect("err erpc cfg"),
        )
        .expect("err erpc");
        let err_journal =
            ExecutionJournal::open(err_dir.path().join("err_journal.redb")).expect("open");
        let err_broadcaster = Broadcaster::with_clock(
            err_erpc,
            err_journal,
            BroadcastClock::Deterministic(Arc::new(AtomicU64::new(TEST_NOW))),
        )
        .expect("err broadcaster");

        let mut err_targets = Vec::new();
        for (i, &(chain, block_hash, tag_byte)) in chains.iter().enumerate() {
            let (entry_key, tx_hash) = submit_journaled_chain_tx(
                &err_broadcaster,
                &wallet,
                chain,
                tag_byte.saturating_add(0x40),
                u64::try_from(i).expect("nonce"),
                block_hash,
            )
            .await;
            *err_conf_slots.get(i).expect("err conf slot").lock().await = Some(tx_hash);
            err_targets.push(entry_key);
        }
        // Enable errors strictly on Base (idx 1) and ArbitrumOne (idx 3) after submission.
        err_flags
            .get(1)
            .expect("base flag")
            .store(true, Ordering::SeqCst);
        err_flags
            .get(3)
            .expect("arb flag")
            .store(true, Ordering::SeqCst);
        for d in &err_delays {
            d.store(10, Ordering::SeqCst);
        }

        let err = err_broadcaster
            .reconcile_journal_entries_batch(&err_targets, TEST_NOW.saturating_add(30))
            .await
            .expect_err("Base/Arbitrum error must fail batch");
        assert!(
            matches!(
                &err,
                ExecError::Rpc(hpm_rpc::RpcError::RpcCallFailed {
                    chain: Chain::Base,
                    ..
                })
            ),
            "canonical Chain order must surface Base error before ArbitrumOne, got {err:?}"
        );
        let &(eth_exec_id, eth_tx_idx) = err_targets.first().expect("eth target");
        let eth_entry = err_broadcaster
            .journal()
            .load_entry(eth_exec_id, eth_tx_idx)
            .expect("load eth entry")
            .expect("eth entry present");
        assert!(
            matches!(eth_entry.state, TxJournalState::Broadcasted { .. }),
            "failed batch must leave EthereumMainnet journal entry unmutated"
        );
        for h in err_handles {
            h.abort();
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive parity and dual-fault error-precedence test across sequential and parallel envelope verification"
    )]
    fn verify_all_signed_envelopes_parallel_matches_sequential_order_and_lowest_index_error_precedence()
     {
        use super::verify_signed_envelopes_parallel;
        use crate::signer::{
            Eip1559FeeParams, sign_sealed_bundle_to_raw_rlp, verify_signed_tx_matches_sealed,
        };
        use hpm_execution_ir::SealedTxEnvelope;

        let mut raw_key = [0x33_u8; 32];
        let wallet = ExecutionSigner::LocalPrivateKey(
            LocalPrivateKeySigner::from_zeroized_bytes(&mut raw_key).expect("wallet"),
        );
        let mut wrong_key = [0x77_u8; 32];
        let wrong_wallet = ExecutionSigner::LocalPrivateKey(
            LocalPrivateKeySigner::from_zeroized_bytes(&mut wrong_key).expect("wrong wallet"),
        );
        let fees = Eip1559FeeParams {
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 100_000_000,
            gas_limit: 120_000,
        };
        let sealed_txs: Vec<SealedTxEnvelope> = (0_u64..24)
            .map(|i| SealedTxEnvelope {
                nonce: 100_u64.saturating_add(i),
                to: address!("0x00000000000000000000000000000000000000b2"),
                value: U256::ZERO,
                data: bytes::Bytes::from(vec![0xaa, 0xbb, u8::try_from(i).expect("small")]),
            })
            .collect();
        let signed_bundle = sign_sealed_bundle_to_raw_rlp(&wallet, Chain::Base, &sealed_txs, fees)
            .expect("sign 24 txs");
        let raw_txs: Vec<bytes::Bytes> = signed_bundle
            .iter()
            .map(|s| bytes::Bytes::clone(&s.raw_eip2718))
            .collect();

        // 1. Parallel verification matches sequential reference bit-for-bit.
        let parallel = verify_signed_envelopes_parallel(
            &sealed_txs,
            &raw_txs,
            Chain::Base,
            wallet.address(),
            fees,
        )
        .expect("parallel verify");
        assert_eq!(parallel.len(), 24);
        for (idx, ((raw, hash), sealed)) in parallel.iter().zip(&sealed_txs).enumerate() {
            let seq_hash = verify_signed_tx_matches_sealed(
                raw.as_ref(),
                u32::try_from(idx).expect("idx"),
                Chain::Base,
                wallet.address(),
                sealed,
                fees,
            )
            .expect("seq verify");
            assert_eq!(*hash, seq_hash);
        }

        // 2. Dual fault: tx #3 has tampered nonce, tx #19 has wrong signer -> tx #3 MUST surface first!
        let mut tampered_txs = raw_txs.clone();
        let mut wrong_nonce_sealed = sealed_txs.get(3).expect("tx 3").clone();
        wrong_nonce_sealed.nonce = 999_999;
        let bad_3 = sign_sealed_bundle_to_raw_rlp(
            &wallet,
            Chain::Base,
            core::slice::from_ref(&wrong_nonce_sealed),
            fees,
        )
        .expect("sign bad 3");
        let bad_19 = sign_sealed_bundle_to_raw_rlp(
            &wrong_wallet,
            Chain::Base,
            core::slice::from_ref(sealed_txs.get(19).expect("tx 19")),
            fees,
        )
        .expect("sign bad 19");
        *tampered_txs.get_mut(3).expect("slot 3") =
            bytes::Bytes::clone(&bad_3.first().expect("bad 3").raw_eip2718);
        *tampered_txs.get_mut(19).expect("slot 19") =
            bytes::Bytes::clone(&bad_19.first().expect("bad 19").raw_eip2718);

        let err = verify_signed_envelopes_parallel(
            &sealed_txs,
            &tampered_txs,
            Chain::Base,
            wallet.address(),
            fees,
        )
        .expect_err("tampered bundle must fail");
        assert!(
            matches!(
                err,
                ExecError::EnvelopeTampered {
                    tx_index: 3,
                    field: "nonce"
                }
            ),
            "parallel verification must report lowest-index error first (tx 3 nonce), got {err:?}"
        );

        // 3. Tail-worker dual fault (chunk 0 clean, tx #9 & tx #19 fail) -> tx #9 MUST win over #19.
        let mut tail_tampered = raw_txs.clone();
        let mut wrong_nonce_9 = sealed_txs.get(9).expect("tx 9").clone();
        wrong_nonce_9.nonce = 888_888;
        let tampered_ninth = sign_sealed_bundle_to_raw_rlp(
            &wallet,
            Chain::Base,
            core::slice::from_ref(&wrong_nonce_9),
            fees,
        )
        .expect("sign tampered ninth");
        *tail_tampered.get_mut(9).expect("slot 9") =
            bytes::Bytes::clone(&tampered_ninth.first().expect("tampered ninth").raw_eip2718);
        *tail_tampered.get_mut(19).expect("slot 19") =
            bytes::Bytes::clone(&bad_19.first().expect("bad 19").raw_eip2718);
        let tail_err = verify_signed_envelopes_parallel(
            &sealed_txs,
            &tail_tampered,
            Chain::Base,
            wallet.address(),
            fees,
        )
        .expect_err("tail-worker tampered bundle must fail");
        assert!(
            matches!(
                tail_err,
                ExecError::EnvelopeTampered {
                    tx_index: 9,
                    field: "nonce"
                }
            ),
            "parallel verification must report lowest-index worker error first (tx 9 nonce), got {tail_err:?}"
        );

        // 4. Length mismatch fails closed before spawning workers.
        let mismatch = verify_signed_envelopes_parallel(
            &sealed_txs,
            raw_txs.get(..23).expect("prefix"),
            Chain::Base,
            wallet.address(),
            fees,
        )
        .expect_err("length mismatch must fail");
        assert!(matches!(mismatch, ExecError::RlpDecodeError(_)));
    }

    #[test]
    fn zero_dom_batch_probe_classifier_matches_serde_json_across_all_shapes() {
        let ref_classify = |text: &str| -> super::BatchProbeOutcome {
            match serde_json::from_str::<Value>(text) {
                Ok(val) => super::classify_batch_probe_json(&val, text),
                Err(err) => {
                    if super::is_batch_rejection_text(text) {
                        super::BatchProbeOutcome::Unsupported
                    } else {
                        super::BatchProbeOutcome::TransientFailure(format!(
                            "invalid JSON-RPC batch probe response: {err}"
                        ))
                    }
                }
            }
        };

        // Fast-path canonical replies (must hit try_classify_batch_probe_fast -> Some)
        let fast_cases = [
            r#"[{"jsonrpc":"2.0","id":1,"result":"0x2105"},{"jsonrpc":"2.0","id":2,"result":"0x2105"}]"#,
            r#"[{"jsonrpc":"2.0","id":2,"result":"0x1"},{"jsonrpc":"2.0","id":1,"result":"0x1"}]"#,
            r#"[{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}},{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"method not found"}}]"#,
            r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Batch requests disabled"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"invalid params"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"Cannot Unmarshal Array into Go value"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":"0x2105"}"#,
            r#"{"jsonrpc":"2.0","id":1,"error":null,"result":"0x2105"}"#,
            r#"[{"jsonrpc":"2.0","id":1,"result":"0x2105"}]"#,
            "[]",
            "[1, 2]",
            "null",
            r#"[{"jsonrpc":"2.0","id":1,"result":"0x2105"},{"jsonrpc":"2.0","id":1,"result":"0x2105"}]"#,
            r#"[{"jsonrpc":"2.0","id":1,"result":"not-hex"},{"jsonrpc":"2.0","id":2,"result":"0x1"}]"#,
            r#"[{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"invalid request"}},{"jsonrpc":"2.0","id":2,"result":"0x1"}]"#,
        ];
        for case in fast_cases {
            let expected = ref_classify(case);
            assert_eq!(
                super::try_classify_batch_probe_fast(case),
                Some(expected.clone()),
                "fast path must handle canonical payload identically: {case}"
            );
            assert_eq!(
                super::classify_batch_probe_text(case),
                expected,
                "classify_batch_probe_text parity mismatch: {case}"
            );
        }

        // Fallback / transient / invalid / duplicate-key / escaped-message cases
        let fallback_cases = [
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32005,"message":"rate limit exceeded"}}"#,
            r#"[{"jsonrpc":"2.0","id":1,"error":{"code":-32005,"message":"busy"}},{"jsonrpc":"2.0","id":2,"result":"0x1"}]"#,
            r#"[{"jsonrpc":"2.0","id":1,"error":{"code":-32005,"message":"busy"}},{"jsonrpc":"2.0","id":1,"result":"0x1"}]"#,
            r#"[{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"line1\nbatch disabled"}},{"jsonrpc":"2.0","id":2,"result":"0x1"}]"#,
            r#"[{"jsonrpc":"2.0","id":1,"id":2,"result":"0x1"},{"jsonrpc":"2.0","id":1,"result":"0x1"}]"#,
            r#"[{"jsonrpc":"2.0","id":1,"result":"0x1",},{"jsonrpc":"2.0","id":2,"result":"0x1"}]"#,
            "not json at all",
            "not json: BATCH not supported",
            r#"[{"jsonrpc":"2.0","id":1,"result":"0x1"},{"jsonrpc":"2.0","id":2,"result":"0x1"}] trailing"#,
        ];
        for case in fallback_cases {
            assert_eq!(
                super::classify_batch_probe_text(case),
                ref_classify(case),
                "fallback parity mismatch: {case}"
            );
        }

        // Single-pass zero-alloc rejection marker detection parity across all 12 markers + mixed case
        let marker_cases = [
            ("BATCH", true),
            ("Cannot Unmarshal Array", true),
            ("Expected A Sequence", true),
            ("Invalid Type: Sequence", true),
            ("Invalid Type: Map", true),
            ("INVALID REQUEST", true),
            ("Missing Field `method`", true),
            ("Deserialization error", true),
            ("Incorrect Call Context", true),
            ("err -32600", true),
            ("err -32700", true),
            ("err -32602", true),
            ("err -32601 method not found", false),
            ("upstream rate limit exceeded", false),
            ("", false),
        ];
        for (text, expected) in marker_cases {
            assert_eq!(
                super::is_batch_rejection_text(text),
                expected,
                "marker detection mismatch for {text:?}"
            );
        }
        let cross_boundary = format!(
            "{}Cannot Unmarshal Array{}",
            "x".repeat(504),
            "y".repeat(64)
        );
        assert!(
            super::is_batch_rejection_text(&cross_boundary),
            "marker spanning 512-byte chunk boundary must still match"
        );
        let long_clean = "z".repeat(1_200);
        assert!(
            !super::is_batch_rejection_text(&long_clean),
            "long clean body must not falsely match"
        );
    }
}
