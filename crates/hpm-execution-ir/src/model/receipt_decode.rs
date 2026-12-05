//! Pure shared receipt and simulated-trace log decoder (design §5.3.5, §5.9; PR-40.2).
//!
//! Both `hpm-runtime::receipts` (on-chain receipts) and `hpm-sim::proceeds` (simulated traces)
//! call [`decode_logs`] so settlement and simulation cannot drift. This module is strictly pure:
//! zero I/O, zero `hpm-runtime` dependency, zero `dyn`, zero `unsafe`, and checked arithmetic
//! throughout.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use alloy_json_abi::{Event, EventParam, Param};
use alloy_primitives::{Address, B256, Bytes, I256, Log, U256, b256};
use hpm_domain::{AssetId, AssetKind, Chain, DiagCode, ResourceAddress};
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

use super::{AbiValue, Proceed, ReceiptRules, YieldRule};

/// `keccak256("Transfer(address,address,uint256)")`, shared by ERC-20 and ERC-721.
const TRANSFER_TOPIC: B256 =
    b256!("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef");

/// Maximum ABI nesting depth accepted when decoding non-indexed event data.
const MAX_ABI_DEPTH: u8 = 16;

/// One log from a transaction receipt or simulated execution trace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecodableLog {
    /// Emitting contract address.
    pub address: Address,
    /// Indexed topics (`topics[0]` is the event signature for non-anonymous events).
    pub topics: Vec<B256>,
    /// ABI-encoded non-indexed event data.
    pub data: Bytes,
    /// Log index within the block or simulated trace.
    pub log_index: u32,
    /// Whether the RPC flagged this log as removed by a reorg.
    pub removed: bool,
}

impl DecodableLog {
    /// Builds a [`DecodableLog`] from an [`alloy_primitives::Log`] and its log index.
    #[must_use]
    pub fn from_primitive(log: &Log, log_index: u32) -> Self {
        Self {
            address: log.address,
            topics: log.topics().to_vec(),
            data: Bytes::clone(&log.data.data),
            log_index,
            removed: false,
        }
    }
}

/// Swap output received above the sum of enforced minimums for one output token in a receipt
/// (design §5.3.5 "Swap surplus", revision 5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapSurplus {
    /// Output token whose receipt transfers exceeded `Σ enforced_min`.
    pub token: AssetId,
    /// Excess amount (`Σ Transfer.value - Σ enforced_min`, strictly positive).
    pub amount: U256,
    /// Lowest `log_index` among the counted swap `Transfer` logs for `token`.
    pub log_index: u32,
}

/// Decoded outcome of running [`decode_logs`] over one receipt or simulated trace.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecodedLogs {
    /// The bound NFT token id minted by `ReceiptRules::binds`, if declared.
    pub bound_id: Option<U256>,
    /// Proceeds booked by `ReceiptRules::yields`, in ascending log order.
    pub proceeds: Vec<Proceed>,
    /// Swap surplus per output token, in deterministic `AssetId` order.
    pub surplus: Vec<SwapSurplus>,
}

/// Failure while decoding receipt or simulated logs against [`ReceiptRules`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of receipt log decoding failures"
)]
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// A log was flagged `removed = true` (reorg inconsistency).
    #[error("log at index {log_index} is flagged removed")]
    RemovedLog {
        /// Index of the removed log.
        log_index: u32,
    },
    /// `IdBindingRule::to` does not match the expected holder.
    #[error("binding rule recipient {actual} does not match holder {expected}")]
    BindingRecipientMismatch {
        /// Expected holder address.
        expected: Address,
        /// Recipient declared on the binding rule.
        actual: Address,
    },
    /// `ReceiptRules::binds` did not match exactly one ERC-721 mint to `to`.
    #[error("expected exactly one ERC-721 mint from {emitter} to {to}, found {found}")]
    BindingMintCount {
        /// Emitting NFT collection.
        emitter: Address,
        /// Expected mint recipient.
        to: Address,
        /// Number of matching mint logs found.
        found: usize,
    },
    /// An anonymous event was supplied in a [`YieldRule`].
    #[error("anonymous event `{event}` is not supported in yield rules")]
    AnonymousEvent {
        /// Event name.
        event: String,
    },
    /// Decoding a candidate yield log against its ABI failed.
    #[error("failed to decode event `{event}` at log index {log_index}: {reason}")]
    EventDecodeFailed {
        /// Event name.
        event: String,
        /// Log index.
        log_index: u32,
        /// Failure detail.
        reason: String,
    },
    /// A yield log matched an allowed emitter and event signature, but failed every candidate
    /// rule's filter (for example another `tokenId` or a non-holder recipient).
    #[error("event `{event}` at log index {log_index} failed filter checks")]
    FilterMismatch {
        /// Event name.
        event: String,
        /// Log index.
        log_index: u32,
    },
    /// More than one yield rule matched the same log.
    #[error("log at index {log_index} matched multiple yield rules")]
    AmbiguousYieldLog {
        /// Log index.
        log_index: u32,
    },
    /// A yield rule referenced an event field that was not present on the decoded log.
    #[error("event `{event}` at log index {log_index} has no field `{field}`")]
    MissingEventField {
        /// Event name.
        event: String,
        /// Missing field name.
        field: String,
        /// Log index.
        log_index: u32,
    },
    /// A yield rule's asset field had an unexpected ABI type.
    #[error("event `{event}` field `{field}` at log index {log_index} has unsupported asset type")]
    InvalidAssetField {
        /// Event name.
        event: String,
        /// Field name.
        field: String,
        /// Log index.
        log_index: u32,
    },
    /// A yield rule's amount field did not decode to an unsigned integer.
    #[error("event `{event}` field `{field}` at log index {log_index} is not an unsigned integer")]
    InvalidAmountField {
        /// Event name.
        event: String,
        /// Field name.
        field: String,
        /// Log index.
        log_index: u32,
    },
    /// `(emitter, program_id)` was absent from `YieldRule::program_assets`.
    #[error(
        "unknown program asset for emitter {emitter} program {program_id} at log index {log_index}"
    )]
    UnknownProgramAsset {
        /// Emitting contract.
        emitter: Address,
        /// Program identifier from the event.
        program_id: U256,
        /// Log index.
        log_index: u32,
    },
    /// An `OutputRule` names a recipient other than the holder.
    #[error("output rule recipient {actual} does not match holder {expected}")]
    OutputRecipientMismatch {
        /// Expected holder address.
        expected: Address,
        /// Recipient declared on the output rule.
        actual: Address,
    },
    /// Summing swap minimums or swap transfer amounts overflowed checked arithmetic.
    #[error("swap output arithmetic overflow for token {token}")]
    AmountOverflow {
        /// Output token whose sum overflowed.
        token: AssetId,
    },
}

impl DecodeError {
    /// Diagnostic code associated with this decoding failure.
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::RemovedLog { .. } => DiagCode::E6100,
            Self::AmountOverflow { .. } => DiagCode::E6112,
            Self::BindingRecipientMismatch { .. }
            | Self::BindingMintCount { .. }
            | Self::AnonymousEvent { .. }
            | Self::EventDecodeFailed { .. }
            | Self::FilterMismatch { .. }
            | Self::AmbiguousYieldLog { .. }
            | Self::MissingEventField { .. }
            | Self::InvalidAssetField { .. }
            | Self::InvalidAmountField { .. }
            | Self::UnknownProgramAsset { .. }
            | Self::OutputRecipientMismatch { .. } => DiagCode::E7105,
        }
    }
}

/// Decodes a receipt's or simulated trace's logs against `rules`.
///
/// - Rejects any log with `removed == true` (`E6100`).
/// - Evaluates `rules.binds` requiring exactly one ERC-721 `Transfer(0, holder, id)` from the
///   declared emitter (`E7105`).
/// - Evaluates `rules.yields`, ignoring emitters outside a rule's allowlist, failing with
///   `E7105` when a matching emitter/event log violates filters, applying `native_alias` and
///   `program_assets`, and marking every booked log index so swap surplus never double-counts it.
/// - Evaluates `rules.outputs` (revision 5.1): per output token, sums ERC-20
///   `Transfer(from, holder, value)` logs where `from` is in `swap_senders` and the log was not
///   booked by a `YieldRule`, emitting one [`SwapSurplus`] when `Σ value > Σ enforced_min`.
///
/// # Errors
/// Returns [`DecodeError`] on reorg-removed logs (`E6100`), arithmetic overflow (`E6112`), or any
/// binding, filter, decoding, or recipient failure (`E7105`).
pub fn decode_logs(
    chain: Chain,
    rules: &ReceiptRules,
    logs: &[DecodableLog],
    holder: Address,
    swap_senders: &BTreeSet<Address>,
) -> Result<DecodedLogs, DecodeError> {
    for log in logs {
        if log.removed {
            return Err(DecodeError::RemovedLog {
                log_index: log.log_index,
            });
        }
    }

    let bound_id = decode_binds(rules, logs, holder)?;
    let (proceeds, booked_log_indices) = decode_yields(chain, rules, logs, swap_senders)?;
    let surplus = decode_surplus(rules, logs, holder, swap_senders, &booked_log_indices)?;

    Ok(DecodedLogs {
        bound_id,
        proceeds,
        surplus,
    })
}

fn decode_binds(
    rules: &ReceiptRules,
    logs: &[DecodableLog],
    holder: Address,
) -> Result<Option<U256>, DecodeError> {
    let Some(bind) = rules.binds else {
        return Ok(None);
    };
    if bind.to != holder {
        return Err(DecodeError::BindingRecipientMismatch {
            expected: holder,
            actual: bind.to,
        });
    }
    let mut found_id: Option<U256> = None;
    let mut count: usize = 0;
    for log in logs {
        if log.address != bind.emitter {
            continue;
        }
        // ERC-721 Transfer(address indexed from, address indexed to, uint256 indexed tokenId)
        let [t0, t1, t2, t3] = log.topics.as_slice() else {
            continue;
        };
        if *t0 != TRANSFER_TOPIC {
            continue;
        }
        let Some(from) = decode_topic_address(*t1) else {
            continue;
        };
        let Some(to) = decode_topic_address(*t2) else {
            continue;
        };
        if from == Address::ZERO && to == bind.to {
            count = count.saturating_add(1);
            found_id = Some(U256::from_be_bytes(t3.0));
        }
    }
    if count != 1 {
        return Err(DecodeError::BindingMintCount {
            emitter: bind.emitter,
            to: bind.to,
            found: count,
        });
    }
    Ok(found_id)
}

#[derive(Clone, Copy, Debug)]
enum FieldLoc {
    Indexed(usize),
    Data(usize),
}

#[derive(Debug)]
struct CompiledEventSpec<'a> {
    expected_topics: usize,
    indexed_types: Vec<SolType>,
    non_indexed_types: Vec<SolType>,
    field_index: BTreeMap<&'a str, FieldLoc>,
}

struct CompiledYieldRule<'a> {
    event_spec: Result<CompiledEventSpec<'a>, String>,
    is_erc20_transfer: bool,
    expected_from: Option<Address>,
}

struct DecodedEventView<'a, 'b> {
    spec: &'a CompiledEventSpec<'a>,
    indexed_vals: &'b [AbiValue],
    data_vals: &'b [AbiValue],
}

impl<'b> DecodedEventView<'_, 'b> {
    fn get(&self, field: &str) -> Option<&'b AbiValue> {
        match self.spec.field_index.get(field).copied()? {
            FieldLoc::Indexed(idx) => self.indexed_vals.get(idx),
            FieldLoc::Data(idx) => self.data_vals.get(idx),
        }
    }
}

type YieldRuleIndex = HashMap<(Address, B256), SmallVec<[usize; 2]>>;

fn compile_yield_rules(
    rules: &ReceiptRules,
) -> Result<(Vec<CompiledYieldRule<'_>>, YieldRuleIndex), DecodeError> {
    let mut compiled = Vec::with_capacity(rules.yields.len());
    let mut by_emitter_topic: YieldRuleIndex = HashMap::new();

    for (idx, rule) in rules.yields.iter().enumerate() {
        if rule.event.anonymous {
            return Err(DecodeError::AnonymousEvent {
                event: String::from(rule.event.name.as_str()),
            });
        }
        let topic = rule.event.selector();
        let is_erc20_transfer = topic == TRANSFER_TOPIC && is_erc20_transfer_event(&rule.event);
        let expected_from =
            rule.filter
                .iter()
                .find(|(k, _)| k == "from")
                .and_then(|(_, v)| match v {
                    AbiValue::Address(addr) => Some(*addr),
                    _ => None,
                });
        let event_spec = compile_event_spec(&rule.event);
        compiled.push(CompiledYieldRule {
            event_spec,
            is_erc20_transfer,
            expected_from,
        });
        for &emitter in rule.emitters.keys() {
            by_emitter_topic
                .entry((emitter, topic))
                .or_default()
                .push(idx);
        }
    }

    Ok((compiled, by_emitter_topic))
}

fn decode_yields(
    chain: Chain,
    rules: &ReceiptRules,
    logs: &[DecodableLog],
    swap_senders: &BTreeSet<Address>,
) -> Result<(Vec<Proceed>, BTreeSet<u32>), DecodeError> {
    if rules.yields.is_empty() {
        return Ok((Vec::new(), BTreeSet::new()));
    }

    let (compiled_rules, rules_by_emitter_topic) = compile_yield_rules(rules)?;
    let mut proceeds = Vec::new();
    let mut booked_log_indices = BTreeSet::new();

    for log in logs {
        let Some(topic0) = log.topics.first().copied() else {
            continue;
        };
        let Some(candidate_indices) = rules_by_emitter_topic.get(&(log.address, topic0)) else {
            continue;
        };
        if let Some(proceed) = match_log_against_yield_candidates(
            chain,
            rules,
            &compiled_rules,
            candidate_indices,
            log,
            swap_senders,
        )? {
            booked_log_indices.insert(log.log_index);
            proceeds.push(proceed);
        }
    }

    Ok((proceeds, booked_log_indices))
}

fn find_or_decode_indexed_topics(
    compiled_rules: &[CompiledYieldRule<'_>],
    spec: &CompiledEventSpec<'_>,
    rule_idx: usize,
    event_name: &str,
    log: &DecodableLog,
    cache: &mut SmallVec<[(usize, Vec<AbiValue>); 1]>,
) -> Result<usize, DecodeError> {
    for (cache_idx, (provider_idx, _)) in cache.iter().enumerate() {
        if let Some(provider) = compiled_rules.get(*provider_idx)
            && let Ok(provider_spec) = &provider.event_spec
            && provider_spec.indexed_types == spec.indexed_types
        {
            return Ok(cache_idx);
        }
    }
    let decoded = decode_log_indexed_topics(log, event_name, spec)?;
    let cache_idx = cache.len();
    cache.push((rule_idx, decoded));
    Ok(cache_idx)
}

fn find_or_decode_non_indexed_payload(
    compiled_rules: &[CompiledYieldRule<'_>],
    spec: &CompiledEventSpec<'_>,
    rule_idx: usize,
    event_name: &str,
    log: &DecodableLog,
    cache: &mut SmallVec<[(usize, Vec<AbiValue>); 1]>,
) -> Result<usize, DecodeError> {
    for (cache_idx, (provider_idx, _)) in cache.iter().enumerate() {
        if let Some(provider) = compiled_rules.get(*provider_idx)
            && let Ok(provider_spec) = &provider.event_spec
            && provider_spec.non_indexed_types == spec.non_indexed_types
        {
            return Ok(cache_idx);
        }
    }
    let decoded = decode_log_non_indexed_data(log, event_name, spec)?;
    let cache_idx = cache.len();
    cache.push((rule_idx, decoded));
    Ok(cache_idx)
}

#[derive(Default)]
struct LogDecodeCache {
    topics: SmallVec<[(usize, Vec<AbiValue>); 1]>,
    payloads: SmallVec<[(usize, Vec<AbiValue>); 1]>,
}

impl LogDecodeCache {
    fn decode_for_rule(
        &mut self,
        compiled_rules: &[CompiledYieldRule<'_>],
        spec: &CompiledEventSpec<'_>,
        rule_idx: usize,
        event_name: &str,
        log: &DecodableLog,
    ) -> Result<(usize, usize), DecodeError> {
        let topics_idx = find_or_decode_indexed_topics(
            compiled_rules,
            spec,
            rule_idx,
            event_name,
            log,
            &mut self.topics,
        )?;
        let payload_idx = find_or_decode_non_indexed_payload(
            compiled_rules,
            spec,
            rule_idx,
            event_name,
            log,
            &mut self.payloads,
        )?;
        Ok((topics_idx, payload_idx))
    }

    fn view<'a>(
        &self,
        spec: &'a CompiledEventSpec<'a>,
        topics_idx: usize,
        payload_idx: usize,
    ) -> Option<DecodedEventView<'a, '_>> {
        let (_, indexed_vals) = self.topics.get(topics_idx)?;
        let (_, data_vals) = self.payloads.get(payload_idx)?;
        Some(DecodedEventView {
            spec,
            indexed_vals,
            data_vals,
        })
    }
}

fn match_log_against_yield_candidates(
    chain: Chain,
    rules: &ReceiptRules,
    compiled_rules: &[CompiledYieldRule<'_>],
    candidate_indices: &[usize],
    log: &DecodableLog,
    swap_senders: &BTreeSet<Address>,
) -> Result<Option<Proceed>, DecodeError> {
    let mut cache = LogDecodeCache::default();
    let mut matched: Option<(usize, usize, usize)> = None;
    let mut all_skipped_as_swap_transfer = true;

    for &idx in candidate_indices {
        let (Some(rule), Some(compiled)) = (rules.yields.get(idx), compiled_rules.get(idx)) else {
            continue;
        };
        let spec = match &compiled.event_spec {
            Ok(spec) => spec,
            Err(reason) => {
                return Err(DecodeError::EventDecodeFailed {
                    event: String::from(rule.event.name.as_str()),
                    log_index: log.log_index,
                    reason: String::from(reason.as_str()),
                });
            }
        };

        let (topics_idx, payload_idx) =
            cache.decode_for_rule(compiled_rules, spec, idx, rule.event.name.as_str(), log)?;
        let Some(decoded) = cache.view(spec, topics_idx, payload_idx) else {
            continue;
        };

        if compiled.is_erc20_transfer
            && is_unrelated_swap_transfer(compiled.expected_from, &decoded, swap_senders)
        {
            continue;
        }
        all_skipped_as_swap_transfer = false;

        if filter_matches(rule, &decoded) {
            if matched.is_some() {
                return Err(DecodeError::AmbiguousYieldLog {
                    log_index: log.log_index,
                });
            }
            matched = Some((idx, topics_idx, payload_idx));
        }
    }

    if all_skipped_as_swap_transfer {
        return Ok(None);
    }

    let Some((rule_idx, topics_idx, payload_idx)) = matched else {
        let event_name = candidate_indices
            .first()
            .and_then(|i| rules.yields.get(*i))
            .map_or_else(String::new, |r| String::from(r.event.name.as_str()));
        return Err(DecodeError::FilterMismatch {
            event: event_name,
            log_index: log.log_index,
        });
    };

    let (Some(rule), Some(compiled)) = (rules.yields.get(rule_idx), compiled_rules.get(rule_idx))
    else {
        return Ok(None);
    };
    let Ok(spec) = &compiled.event_spec else {
        return Ok(None);
    };
    let Some(decoded) = cache.view(spec, topics_idx, payload_idx) else {
        return Ok(None);
    };
    build_matched_proceed(chain, rule, log, &decoded)
}

fn build_matched_proceed(
    chain: Chain,
    rule: &YieldRule,
    log: &DecodableLog,
    decoded: &DecodedEventView<'_, '_>,
) -> Result<Option<Proceed>, DecodeError> {
    let Some(&origin) = rule.emitters.get(&log.address) else {
        return Ok(None);
    };
    let asset = resolve_yield_asset(chain, rule, log.address, log.log_index, decoded)?;
    let amount = resolve_yield_amount(rule, log.log_index, decoded)?;
    Ok(Some(Proceed {
        source: copy_resource_address(&rule.source, log.log_index)?,
        origin,
        asset,
        amount,
        log_index: log.log_index,
    }))
}

fn is_erc20_transfer_event(event: &Event) -> bool {
    if event.inputs.len() != 3 {
        return false;
    }
    let Some(p0) = event.inputs.first() else {
        return false;
    };
    let Some(p1) = event.inputs.get(1) else {
        return false;
    };
    let Some(p2) = event.inputs.get(2) else {
        return false;
    };
    p0.indexed
        && p1.indexed
        && !p2.indexed
        && p0.ty == "address"
        && p1.ty == "address"
        && p2.ty == "uint256"
}

fn is_unrelated_swap_transfer(
    expected_from: Option<Address>,
    decoded: &DecodedEventView<'_, '_>,
    swap_senders: &BTreeSet<Address>,
) -> bool {
    if swap_senders.is_empty() {
        return false;
    }
    let Some(AbiValue::Address(log_from)) = decoded.get("from") else {
        return false;
    };
    let Some(AbiValue::Address(log_to)) = decoded.get("to") else {
        return false;
    };
    if expected_from == Some(*log_from) {
        return false;
    }
    swap_senders.contains(log_from) || swap_senders.contains(log_to)
}

fn filter_matches(rule: &YieldRule, decoded: &DecodedEventView<'_, '_>) -> bool {
    rule.filter.iter().all(|(field, expected)| {
        decoded
            .get(field.as_str())
            .is_some_and(|actual| abi_values_equal(actual, expected))
    })
}

fn abi_values_equal(a: &AbiValue, b: &AbiValue) -> bool {
    match (a, b) {
        (AbiValue::Uint(x, _), AbiValue::Uint(y, _)) => x == y,
        (AbiValue::Int(x, _), AbiValue::Int(y, _)) => x == y,
        _ => a == b,
    }
}

fn resolve_yield_asset(
    chain: Chain,
    rule: &YieldRule,
    emitter: Address,
    log_index: u32,
    decoded: &DecodedEventView<'_, '_>,
) -> Result<AssetId, DecodeError> {
    let Some(field) = rule.asset_field.as_deref() else {
        return Ok(if rule.native_alias == Some(emitter) {
            AssetId::native(chain)
        } else {
            AssetId::erc20(chain, emitter)
        });
    };
    let Some(val) = decoded.get(field) else {
        return Err(DecodeError::MissingEventField {
            event: String::from(rule.event.name.as_str()),
            field: String::from(field),
            log_index,
        });
    };
    match val {
        AbiValue::Address(token) => Ok(if rule.native_alias == Some(*token) {
            AssetId::native(chain)
        } else {
            AssetId::erc20(chain, *token)
        }),
        AbiValue::Uint(program_id, _) => rule
            .program_assets
            .get(&(emitter, *program_id))
            .copied()
            .ok_or(DecodeError::UnknownProgramAsset {
                emitter,
                program_id: *program_id,
                log_index,
            }),
        _ => Err(DecodeError::InvalidAssetField {
            event: String::from(rule.event.name.as_str()),
            field: String::from(field),
            log_index,
        }),
    }
}

fn resolve_yield_amount(
    rule: &YieldRule,
    log_index: u32,
    decoded: &DecodedEventView<'_, '_>,
) -> Result<U256, DecodeError> {
    let Some(val) = decoded.get(rule.amount_field.as_str()) else {
        return Err(DecodeError::MissingEventField {
            event: String::from(rule.event.name.as_str()),
            field: String::from(rule.amount_field.as_str()),
            log_index,
        });
    };
    match val {
        AbiValue::Uint(amount, _) => Ok(*amount),
        _ => Err(DecodeError::InvalidAmountField {
            event: String::from(rule.event.name.as_str()),
            field: String::from(rule.amount_field.as_str()),
            log_index,
        }),
    }
}

struct SurplusAccumulator {
    token: AssetId,
    min_sum: U256,
    received: U256,
    lowest_log_index: Option<u32>,
}

fn decode_surplus(
    rules: &ReceiptRules,
    logs: &[DecodableLog],
    holder: Address,
    swap_senders: &BTreeSet<Address>,
    booked_log_indices: &BTreeSet<u32>,
) -> Result<Vec<SwapSurplus>, DecodeError> {
    if rules.outputs.is_empty() {
        return Ok(Vec::new());
    }

    let mut min_by_token: BTreeMap<AssetId, U256> = BTreeMap::new();
    for out in &rules.outputs {
        if out.to != holder {
            return Err(DecodeError::OutputRecipientMismatch {
                expected: holder,
                actual: out.to,
            });
        }
        let entry = min_by_token.entry(out.token).or_insert(U256::ZERO);
        *entry = entry
            .checked_add(out.enforced_min)
            .ok_or(DecodeError::AmountOverflow { token: out.token })?;
    }

    let mut accumulators: Vec<SurplusAccumulator> = Vec::with_capacity(min_by_token.len());
    let mut by_token_addr: HashMap<Address, SmallVec<[usize; 1]>> =
        HashMap::with_capacity(min_by_token.len());
    for (token, min_sum) in min_by_token {
        let AssetKind::Erc20(token_addr) = token.kind else {
            continue;
        };
        let acc_idx = accumulators.len();
        accumulators.push(SurplusAccumulator {
            token,
            min_sum,
            received: U256::ZERO,
            lowest_log_index: None,
        });
        by_token_addr.entry(token_addr).or_default().push(acc_idx);
    }

    if accumulators.is_empty() {
        return Ok(Vec::new());
    }

    for log in logs {
        let Some(acc_indices) = by_token_addr.get(&log.address) else {
            continue;
        };
        if booked_log_indices.contains(&log.log_index) {
            continue;
        }
        let [t0, t1, t2] = log.topics.as_slice() else {
            continue;
        };
        if *t0 != TRANSFER_TOPIC || log.data.len() != 32 {
            continue;
        }
        let Some(from) = decode_topic_address(*t1) else {
            continue;
        };
        let Some(to) = decode_topic_address(*t2) else {
            continue;
        };
        if to != holder || !swap_senders.contains(&from) {
            continue;
        }
        let value = U256::from_be_slice(log.data.as_ref());
        for &acc_idx in acc_indices {
            if let Some(acc) = accumulators.get_mut(acc_idx) {
                acc.received = acc
                    .received
                    .checked_add(value)
                    .ok_or(DecodeError::AmountOverflow { token: acc.token })?;
                acc.lowest_log_index = Some(
                    acc.lowest_log_index
                        .map_or(log.log_index, |prev| prev.min(log.log_index)),
                );
            }
        }
    }

    let mut surplus = Vec::new();
    for acc in accumulators {
        if let Some(excess) = acc.received.checked_sub(acc.min_sum)
            && !excess.is_zero()
            && let Some(log_index) = acc.lowest_log_index
        {
            surplus.push(SwapSurplus {
                token: acc.token,
                amount: excess,
                log_index,
            });
        }
    }

    Ok(surplus)
}

fn copy_resource_address(
    addr: &ResourceAddress,
    log_index: u32,
) -> Result<ResourceAddress, DecodeError> {
    ResourceAddress::new(addr.name(), addr.key()).map_err(|_| DecodeError::EventDecodeFailed {
        event: String::from("yield"),
        log_index,
        reason: String::from("invalid resource address on yield rule"),
    })
}

// ============================================================================
// Pure Solidity ABI event & tuple decoder (zero dyn, zero unsafe, checked math)
// ============================================================================

fn compile_event_spec(event: &Event) -> Result<CompiledEventSpec<'_>, String> {
    let mut indexed_types = Vec::new();
    let mut indexed_names: Vec<&str> = Vec::new();
    let mut non_indexed_types = Vec::new();
    let mut non_indexed_names: Vec<&str> = Vec::new();

    for param in &event.inputs {
        let sol_ty = parse_event_param_type(param)?;
        if param.indexed {
            indexed_types.push(sol_ty);
            indexed_names.push(param.name.as_str());
        } else {
            non_indexed_types.push(sol_ty);
            non_indexed_names.push(param.name.as_str());
        }
    }

    let expected_topics = indexed_types
        .len()
        .checked_add(1)
        .ok_or_else(|| String::from("topic count overflow"))?;

    let mut field_index: BTreeMap<&str, FieldLoc> = BTreeMap::new();
    for (idx, name) in indexed_names.into_iter().enumerate() {
        field_index.insert(name, FieldLoc::Indexed(idx));
    }
    for (idx, name) in non_indexed_names.into_iter().enumerate() {
        field_index.insert(name, FieldLoc::Data(idx));
    }

    Ok(CompiledEventSpec {
        expected_topics,
        indexed_types,
        non_indexed_types,
        field_index,
    })
}

fn decode_log_indexed_topics(
    log: &DecodableLog,
    event_name: &str,
    spec: &CompiledEventSpec<'_>,
) -> Result<Vec<AbiValue>, DecodeError> {
    let fail = |reason: &str| DecodeError::EventDecodeFailed {
        event: String::from(event_name),
        log_index: log.log_index,
        reason: String::from(reason),
    };
    if log.topics.len() != spec.expected_topics {
        return Err(fail("topic count does not match event ABI"));
    }
    let mut values = Vec::with_capacity(spec.indexed_types.len());
    let mut topic_idx: usize = 1;
    for sol_ty in &spec.indexed_types {
        let topic = log
            .topics
            .get(topic_idx)
            .copied()
            .ok_or_else(|| fail("missing indexed topic"))?;
        topic_idx = topic_idx
            .checked_add(1)
            .ok_or_else(|| fail("topic index overflow"))?;
        let val = decode_indexed_topic(topic, sol_ty).map_err(|r| fail(&r))?;
        values.push(val);
    }
    Ok(values)
}

fn decode_log_non_indexed_data(
    log: &DecodableLog,
    event_name: &str,
    spec: &CompiledEventSpec<'_>,
) -> Result<Vec<AbiValue>, DecodeError> {
    let fail = |reason: &str| DecodeError::EventDecodeFailed {
        event: String::from(event_name),
        log_index: log.log_index,
        reason: String::from(reason),
    };
    if spec.non_indexed_types.is_empty() {
        if !log.data.is_empty() {
            return Err(fail("unexpected non-empty data for fully indexed event"));
        }
        return Ok(Vec::new());
    }
    decode_non_indexed_tuple(log.data.as_ref(), &spec.non_indexed_types).map_err(|r| fail(&r))
}

fn decode_non_indexed_tuple(data: &[u8], types: &[SolType]) -> Result<Vec<AbiValue>, String> {
    let mut head_offset: usize = 0;
    let mut out = Vec::with_capacity(types.len());
    for ty in types {
        let value = decode_head_item(data, head_offset, ty, 1)?;
        let words = ty
            .static_word_count()
            .ok_or_else(|| String::from("ABI head size overflow"))?;
        let advance = words
            .checked_mul(32)
            .ok_or_else(|| String::from("ABI head byte size overflow"))?;
        head_offset = head_offset
            .checked_add(advance)
            .ok_or_else(|| String::from("ABI head offset overflow"))?;
        out.push(value);
    }
    Ok(out)
}

#[derive(Debug, PartialEq, Eq)]
enum SolType {
    Bool,
    Address,
    Uint(u16),
    Int(u16),
    FixedBytes(u8),
    Bytes,
    Text,
    FixedArray(Box<Self>, usize),
    Array(Box<Self>),
    Tuple(Vec<(Option<String>, Self)>),
}

impl SolType {
    fn is_dynamic(&self) -> bool {
        match self {
            Self::Bool | Self::Address | Self::Uint(_) | Self::Int(_) | Self::FixedBytes(_) => {
                false
            }
            Self::Bytes | Self::Text | Self::Array(_) => true,
            Self::FixedArray(inner, len) => *len > 0 && inner.is_dynamic(),
            Self::Tuple(elems) => elems.iter().any(|(_, ty)| ty.is_dynamic()),
        }
    }

    fn static_word_count(&self) -> Option<usize> {
        if self.is_dynamic() {
            return Some(1);
        }
        match self {
            Self::Bool | Self::Address | Self::Uint(_) | Self::Int(_) | Self::FixedBytes(_) => {
                Some(1)
            }
            Self::FixedArray(inner, len) => inner.static_word_count()?.checked_mul(*len),
            Self::Tuple(elems) => {
                let mut total: usize = 0;
                for (_, ty) in elems {
                    total = total.checked_add(ty.static_word_count()?)?;
                }
                Some(total)
            }
            Self::Bytes | Self::Text | Self::Array(_) => Some(1),
        }
    }
}

fn parse_event_param_type(param: &EventParam) -> Result<SolType, String> {
    parse_sol_type(param.ty.as_str(), &param.components, 0)
}

fn parse_param_type(param: &Param, depth: u8) -> Result<SolType, String> {
    parse_sol_type(param.ty.as_str(), &param.components, depth)
}

fn parse_sol_type(ty: &str, components: &[Param], depth: u8) -> Result<SolType, String> {
    if depth >= MAX_ABI_DEPTH {
        return Err(String::from("ABI type nesting exceeds depth limit"));
    }
    let next_depth = depth
        .checked_add(1)
        .ok_or_else(|| String::from("depth overflow"))?;

    if let Some(base) = ty.strip_suffix("[]") {
        let inner = parse_sol_type(base, components, next_depth)?;
        return Ok(SolType::Array(Box::new(inner)));
    }
    if let Some(open) = ty.rfind('[')
        && ty.ends_with(']')
    {
        let base = &ty[..open];
        let len_str = &ty[open.checked_add(1).ok_or_else(|| String::from("slice"))?
            ..ty.len()
                .checked_sub(1)
                .ok_or_else(|| String::from("slice"))?];
        let len = len_str
            .parse::<usize>()
            .map_err(|_| String::from("invalid fixed array length"))?;
        let inner = parse_sol_type(base, components, next_depth)?;
        return Ok(SolType::FixedArray(Box::new(inner), len));
    }

    match ty {
        "bool" => Ok(SolType::Bool),
        "address" => Ok(SolType::Address),
        "bytes" => Ok(SolType::Bytes),
        "string" => Ok(SolType::Text),
        "uint" => Ok(SolType::Uint(256)),
        "int" => Ok(SolType::Int(256)),
        "tuple" => {
            let mut out = Vec::with_capacity(components.len());
            for comp in components {
                let comp_ty = parse_param_type(comp, next_depth)?;
                let name = if comp.name.is_empty() {
                    None
                } else {
                    Some(String::from(comp.name.as_str()))
                };
                out.push((name, comp_ty));
            }
            Ok(SolType::Tuple(out))
        }
        other => {
            if let Some(bits_str) = other.strip_prefix("uint") {
                let bits = bits_str
                    .parse::<u16>()
                    .map_err(|_| String::from("invalid uint width"))?;
                if bits == 0 || bits > 256 || bits % 8 != 0 {
                    return Err(String::from("invalid uint bit width"));
                }
                return Ok(SolType::Uint(bits));
            }
            if let Some(bits_str) = other.strip_prefix("int") {
                let bits = bits_str
                    .parse::<u16>()
                    .map_err(|_| String::from("invalid int width"))?;
                if bits == 0 || bits > 256 || bits % 8 != 0 {
                    return Err(String::from("invalid int bit width"));
                }
                return Ok(SolType::Int(bits));
            }
            if let Some(len_str) = other.strip_prefix("bytes") {
                let size = len_str
                    .parse::<u8>()
                    .map_err(|_| String::from("invalid bytesN width"))?;
                if size == 0 || size > 32 {
                    return Err(String::from("invalid bytesN byte width"));
                }
                return Ok(SolType::FixedBytes(size));
            }
            Err(format!("unsupported Solidity ABI type `{other}`"))
        }
    }
}

fn decode_indexed_topic(topic: B256, sol_ty: &SolType) -> Result<AbiValue, String> {
    match sol_ty {
        SolType::Bool
        | SolType::Address
        | SolType::Uint(_)
        | SolType::Int(_)
        | SolType::FixedBytes(_) => decode_static_word(topic.0, sol_ty),
        SolType::Bytes
        | SolType::Text
        | SolType::Array(_)
        | SolType::FixedArray(_, _)
        | SolType::Tuple(_) => Ok(AbiValue::FixedBytes(topic, 32)),
    }
}

fn decode_topic_address(topic: B256) -> Option<Address> {
    let slice = topic.as_slice();
    if slice.get(..12)?.iter().any(|&b| b != 0) {
        return None;
    }
    Some(Address::from_slice(slice.get(12..32)?))
}

fn decode_static_word(word: [u8; 32], sol_ty: &SolType) -> Result<AbiValue, String> {
    match sol_ty {
        SolType::Bool => {
            if word[..31].iter().any(|&b| b != 0) || word[31] > 1 {
                return Err(String::from("invalid ABI bool word"));
            }
            Ok(AbiValue::Bool(word[31] == 1))
        }
        SolType::Address => {
            if word[..12].iter().any(|&b| b != 0) {
                return Err(String::from("dirty upper bytes in ABI address word"));
            }
            Ok(AbiValue::Address(Address::from_slice(&word[12..32])))
        }
        SolType::Uint(bits) => {
            let val = U256::from_be_bytes(word);
            if *bits < 256 {
                let shift = usize::from(*bits);
                let max = U256::ONE
                    .checked_shl(shift)
                    .and_then(|v| v.checked_sub(U256::ONE))
                    .ok_or_else(|| String::from("uint mask overflow"))?;
                if val > max {
                    return Err(String::from("ABI uint value exceeds declared bit width"));
                }
            }
            Ok(AbiValue::Uint(val, *bits))
        }
        SolType::Int(bits) => {
            let raw = U256::from_be_bytes(word);
            let signed = I256::from_raw(raw);
            if *bits < 256 {
                let byte_width = usize::from(*bits) / 8;
                let pad_len = 32_usize
                    .checked_sub(byte_width)
                    .ok_or_else(|| String::from("int width overflow"))?;
                let sign_byte = word
                    .get(pad_len)
                    .copied()
                    .ok_or_else(|| String::from("int sign byte out of bounds"))?;
                let expected_pad = if sign_byte & 0x80 != 0 { 0xff } else { 0x00 };
                let pad = word
                    .get(..pad_len)
                    .ok_or_else(|| String::from("int padding out of bounds"))?;
                if pad.iter().any(|&b| b != expected_pad) {
                    return Err(String::from("ABI int word not properly sign-extended"));
                }
            }
            Ok(AbiValue::Int(signed, *bits))
        }
        SolType::FixedBytes(size) => {
            let size_usize = usize::from(*size);
            let trailing = word
                .get(size_usize..)
                .ok_or_else(|| String::from("bytesN size out of bounds"))?;
            if trailing.iter().any(|&b| b != 0) {
                return Err(String::from("dirty trailing bytes in ABI bytesN word"));
            }
            Ok(AbiValue::FixedBytes(B256::from(word), *size))
        }
        _ => Err(String::from("expected static scalar ABI type")),
    }
}

fn read_word(data: &[u8], offset: usize) -> Result<[u8; 32], String> {
    let end = offset
        .checked_add(32)
        .ok_or_else(|| String::from("ABI offset overflow"))?;
    let slice = data
        .get(offset..end)
        .ok_or_else(|| String::from("ABI data truncated"))?;
    let mut word = [0_u8; 32];
    word.copy_from_slice(slice);
    Ok(word)
}

fn read_usize_word(data: &[u8], offset: usize) -> Result<usize, String> {
    let word = read_word(data, offset)?;
    let val = U256::from_be_bytes(word);
    usize::try_from(val).map_err(|_| String::from("ABI offset or length exceeds usize"))
}

fn decode_tuple_slice(
    data: &[u8],
    elems: &[(Option<String>, SolType)],
    depth: u8,
) -> Result<Vec<(Option<String>, AbiValue)>, String> {
    if depth >= MAX_ABI_DEPTH {
        return Err(String::from("ABI decode depth limit exceeded"));
    }
    let next_depth = depth
        .checked_add(1)
        .ok_or_else(|| String::from("depth overflow"))?;
    let mut head_offset: usize = 0;
    let mut out = Vec::with_capacity(elems.len());

    for (name, ty) in elems {
        let value = decode_head_item(data, head_offset, ty, next_depth)?;
        let words = ty
            .static_word_count()
            .ok_or_else(|| String::from("ABI head size overflow"))?;
        let advance = words
            .checked_mul(32)
            .ok_or_else(|| String::from("ABI head byte size overflow"))?;
        head_offset = head_offset
            .checked_add(advance)
            .ok_or_else(|| String::from("ABI head offset overflow"))?;
        out.push((name.as_deref().map(String::from), value));
    }
    Ok(out)
}

fn decode_head_item(
    data: &[u8],
    head_offset: usize,
    ty: &SolType,
    depth: u8,
) -> Result<AbiValue, String> {
    if depth >= MAX_ABI_DEPTH {
        return Err(String::from("ABI decode depth limit exceeded"));
    }
    let next_depth = depth
        .checked_add(1)
        .ok_or_else(|| String::from("depth overflow"))?;
    if !ty.is_dynamic() {
        return decode_static_at(data, head_offset, ty, next_depth);
    }
    let tail_offset = read_usize_word(data, head_offset)?;
    let tail = data
        .get(tail_offset..)
        .ok_or_else(|| String::from("ABI dynamic offset out of bounds"))?;
    match ty {
        SolType::Bytes => {
            let len = read_usize_word(tail, 0)?;
            let end = 32_usize
                .checked_add(len)
                .ok_or_else(|| String::from("bytes length overflow"))?;
            let bytes = tail
                .get(32..end)
                .ok_or_else(|| String::from("ABI bytes truncated"))?;
            Ok(AbiValue::Bytes(Bytes::copy_from_slice(bytes)))
        }
        SolType::Text => {
            let len = read_usize_word(tail, 0)?;
            let end = 32_usize
                .checked_add(len)
                .ok_or_else(|| String::from("string length overflow"))?;
            let raw = tail
                .get(32..end)
                .ok_or_else(|| String::from("ABI string truncated"))?;
            let text = std::str::from_utf8(raw)
                .map_err(|_| String::from("ABI string is not valid UTF-8"))?;
            Ok(AbiValue::Text(String::from(text)))
        }
        SolType::Array(inner) => {
            let len = read_usize_word(tail, 0)?;
            let body = tail
                .get(32..)
                .ok_or_else(|| String::from("ABI array body truncated"))?;
            decode_array_body(body, inner, len, next_depth)
        }
        SolType::FixedArray(inner, len) => decode_array_body(tail, inner, *len, next_depth),
        SolType::Tuple(elems) => Ok(AbiValue::Tuple(decode_tuple_slice(
            tail, elems, next_depth,
        )?)),
        SolType::Bool
        | SolType::Address
        | SolType::Uint(_)
        | SolType::Int(_)
        | SolType::FixedBytes(_) => Err(String::from("scalar type cannot be dynamic")),
    }
}

fn decode_static_at(
    data: &[u8],
    offset: usize,
    ty: &SolType,
    depth: u8,
) -> Result<AbiValue, String> {
    if depth >= MAX_ABI_DEPTH {
        return Err(String::from("ABI decode depth limit exceeded"));
    }
    let next_depth = depth
        .checked_add(1)
        .ok_or_else(|| String::from("depth overflow"))?;
    match ty {
        SolType::Bool
        | SolType::Address
        | SolType::Uint(_)
        | SolType::Int(_)
        | SolType::FixedBytes(_) => {
            let word = read_word(data, offset)?;
            decode_static_word(word, ty)
        }
        SolType::FixedArray(inner, len) => {
            let sub = data
                .get(offset..)
                .ok_or_else(|| String::from("ABI fixed array out of bounds"))?;
            decode_array_body(sub, inner, *len, next_depth)
        }
        SolType::Tuple(elems) => {
            let sub = data
                .get(offset..)
                .ok_or_else(|| String::from("ABI static tuple out of bounds"))?;
            Ok(AbiValue::Tuple(decode_tuple_slice(sub, elems, next_depth)?))
        }
        SolType::Bytes | SolType::Text | SolType::Array(_) => {
            Err(String::from("dynamic type decoded as static"))
        }
    }
}

fn decode_array_body(
    body: &[u8],
    inner: &SolType,
    len: usize,
    depth: u8,
) -> Result<AbiValue, String> {
    if depth >= MAX_ABI_DEPTH {
        return Err(String::from("ABI decode depth limit exceeded"));
    }
    let elem_words = inner
        .static_word_count()
        .ok_or_else(|| String::from("array element size overflow"))?;
    let elem_stride = elem_words
        .checked_mul(32)
        .ok_or_else(|| String::from("array element stride overflow"))?;
    let total_head = len
        .checked_mul(elem_stride)
        .ok_or_else(|| String::from("array head size overflow"))?;
    if total_head > body.len() {
        return Err(String::from("ABI array truncated"));
    }

    let next_depth = depth
        .checked_add(1)
        .ok_or_else(|| String::from("depth overflow"))?;
    let mut items = Vec::with_capacity(len);
    let mut head_offset: usize = 0;
    for _ in 0..len {
        items.push(decode_head_item(body, head_offset, inner, next_depth)?);
        head_offset = head_offset
            .checked_add(elem_stride)
            .ok_or_else(|| String::from("array head offset overflow"))?;
    }
    Ok(AbiValue::Array(items))
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{LogData, address};

    use super::*;
    use crate::model::{BucketId, IdBindingRule, OutputRule};

    const HOLDER: Address = address!("0x1111111111111111111111111111111111111111");
    const OTHER: Address = address!("0x2222222222222222222222222222222222222222");
    const COLLECTION: Address = address!("0x3333333333333333333333333333333333333333");
    const MANAGER: Address = address!("0x4444444444444444444444444444444444444444");
    const POOL_A: Address = address!("0x5555555555555555555555555555555555555555");
    const WRAPPED_NATIVE: Address = address!("0x4200000000000000000000000000000000000006");
    const REWARD_TOKEN: Address = address!("0x940181a94A35A4569E4529A3CDfB74e38FD98631");
    const QUOTE_TOKEN: Address = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    const GAUGE: Address = address!("0x6666666666666666666666666666666666666666");
    const ROUTER: Address = address!("0x7777777777777777777777777777777777777777");

    fn addr_topic(addr: Address) -> B256 {
        let mut word = [0_u8; 32];
        word[12..32].copy_from_slice(addr.as_slice());
        B256::from(word)
    }

    fn u256_topic(val: U256) -> B256 {
        B256::from(val.to_be_bytes::<32>())
    }

    fn u256_data(val: U256) -> Bytes {
        Bytes::copy_from_slice(&val.to_be_bytes::<32>())
    }

    fn erc721_transfer_log(
        emitter: Address,
        from: Address,
        to: Address,
        token_id: U256,
        log_index: u32,
    ) -> DecodableLog {
        DecodableLog {
            address: emitter,
            topics: vec![
                TRANSFER_TOPIC,
                addr_topic(from),
                addr_topic(to),
                u256_topic(token_id),
            ],
            data: Bytes::new(),
            log_index,
            removed: false,
        }
    }

    fn erc20_transfer_log(
        token: Address,
        from: Address,
        to: Address,
        amount: U256,
        log_index: u32,
    ) -> DecodableLog {
        DecodableLog {
            address: token,
            topics: vec![TRANSFER_TOPIC, addr_topic(from), addr_topic(to)],
            data: u256_data(amount),
            log_index,
            removed: false,
        }
    }

    fn src(name: &str) -> ResourceAddress {
        ResourceAddress::new(name, None).expect("valid")
    }

    #[test]
    fn receipt_decode_binds_requires_exactly_one_erc721_mint() {
        let rules = ReceiptRules {
            binds: Some(IdBindingRule {
                emitter: COLLECTION,
                to: HOLDER,
            }),
            yields: Vec::new(),
            outputs: Vec::new(),
        };
        let senders = BTreeSet::new();

        // Zero mints -> E7105
        let err_zero = decode_logs(Chain::Base, &rules, &[], HOLDER, &senders)
            .expect_err("zero mints must fail");
        assert_eq!(err_zero.diag_code(), DiagCode::E7105);

        // Mint from another collection + transfer (non-mint) are ignored; exactly one mint succeeds.
        let logs = vec![
            erc721_transfer_log(OTHER, Address::ZERO, HOLDER, U256::from(99_u64), 0),
            erc721_transfer_log(COLLECTION, OTHER, HOLDER, U256::from(100_u64), 1),
            erc721_transfer_log(COLLECTION, Address::ZERO, HOLDER, U256::from(42_u64), 2),
        ];
        let decoded = decode_logs(Chain::Base, &rules, &logs, HOLDER, &senders).expect("one mint");
        assert_eq!(decoded.bound_id, Some(U256::from(42_u64)));

        // Two mints -> E7105
        let dup_logs = vec![
            erc721_transfer_log(COLLECTION, Address::ZERO, HOLDER, U256::from(42_u64), 1),
            erc721_transfer_log(COLLECTION, Address::ZERO, HOLDER, U256::from(43_u64), 2),
        ];
        let err_two = decode_logs(Chain::Base, &rules, &dup_logs, HOLDER, &senders)
            .expect_err("two mints must fail");
        assert_eq!(err_two.diag_code(), DiagCode::E7105);

        // Mint to a non-holder -> zero matching mints -> E7105
        let wrong_to = vec![erc721_transfer_log(
            COLLECTION,
            Address::ZERO,
            OTHER,
            U256::from(42_u64),
            1,
        )];
        let err_recipient = decode_logs(Chain::Base, &rules, &wrong_to, HOLDER, &senders)
            .expect_err("mint to non-holder must fail");
        assert_eq!(err_recipient.diag_code(), DiagCode::E7105);

        // Removed log -> E6100
        let mut removed =
            erc721_transfer_log(COLLECTION, Address::ZERO, HOLDER, U256::from(42_u64), 3);
        removed.removed = true;
        let err_removed = decode_logs(Chain::Base, &rules, &[removed], HOLDER, &senders)
            .expect_err("removed log must fail");
        assert_eq!(err_removed.diag_code(), DiagCode::E6100);
    }

    fn claim_rules() -> (Event, Event, ReceiptRules) {
        let claim_fees = Event::parse(
            "event ClaimFees(uint256 indexed tokenId, address indexed recipient, address indexed token, uint256 amount)",
        )
        .expect("ClaimFees event");
        let claim_incentives = Event::parse(
            "event ClaimIncentives(uint256 indexed tokenId, address indexed recipient, uint256 indexed programId, uint256 amount)",
        )
        .expect("ClaimIncentives event");
        let rules = ReceiptRules {
            binds: None,
            yields: vec![
                YieldRule {
                    source: src("stake"),
                    policy: None,
                    event: claim_fees.clone(),
                    emitters: BTreeMap::from([(MANAGER, POOL_A)]),
                    filter: vec![
                        ("tokenId".into(), AbiValue::Uint(U256::from(7_u64), 256)),
                        ("recipient".into(), AbiValue::Address(HOLDER)),
                    ],
                    asset_field: Some("token".into()),
                    amount_field: "amount".into(),
                    native_alias: Some(WRAPPED_NATIVE),
                    program_assets: BTreeMap::new(),
                },
                YieldRule {
                    source: src("stake"),
                    policy: None,
                    event: claim_incentives.clone(),
                    emitters: BTreeMap::from([(MANAGER, POOL_A)]),
                    filter: vec![
                        ("tokenId".into(), AbiValue::Uint(U256::from(7_u64), 256)),
                        ("recipient".into(), AbiValue::Address(HOLDER)),
                    ],
                    asset_field: Some("programId".into()),
                    amount_field: "amount".into(),
                    native_alias: None,
                    program_assets: BTreeMap::from([(
                        (MANAGER, U256::from(11_u64)),
                        AssetId::erc20(Chain::Base, QUOTE_TOKEN),
                    )]),
                },
            ],
            outputs: Vec::new(),
        };
        (claim_fees, claim_incentives, rules)
    }

    #[test]
    fn receipt_decode_yields_native_alias_and_program_assets() {
        let (claim_fees, claim_incentives, rules) = claim_rules();
        let senders = BTreeSet::new();
        let ok_logs = vec![
            // Unknown emitter is silently ignored.
            DecodableLog {
                address: OTHER,
                topics: vec![
                    claim_fees.selector(),
                    u256_topic(U256::from(999_u64)),
                    addr_topic(OTHER),
                    addr_topic(QUOTE_TOKEN),
                ],
                data: u256_data(U256::from(1_u64)),
                log_index: 0,
                removed: false,
            },
            // Wrapped native fee is booked as native ETH via native_alias.
            DecodableLog {
                address: MANAGER,
                topics: vec![
                    claim_fees.selector(),
                    u256_topic(U256::from(7_u64)),
                    addr_topic(HOLDER),
                    addr_topic(WRAPPED_NATIVE),
                ],
                data: u256_data(U256::from(500_u64)),
                log_index: 1,
                removed: false,
            },
            // Program 11 maps to QUOTE_TOKEN via program_assets.
            DecodableLog {
                address: MANAGER,
                topics: vec![
                    claim_incentives.selector(),
                    u256_topic(U256::from(7_u64)),
                    addr_topic(HOLDER),
                    u256_topic(U256::from(11_u64)),
                ],
                data: u256_data(U256::from(750_u64)),
                log_index: 2,
                removed: false,
            },
        ];

        let decoded = decode_logs(Chain::Base, &rules, &ok_logs, HOLDER, &senders).expect("ok");
        assert_eq!(
            decoded.proceeds,
            vec![
                Proceed {
                    source: src("stake"),
                    origin: POOL_A,
                    asset: AssetId::native(Chain::Base),
                    amount: U256::from(500_u64),
                    log_index: 1,
                },
                Proceed {
                    source: src("stake"),
                    origin: POOL_A,
                    asset: AssetId::erc20(Chain::Base, QUOTE_TOKEN),
                    amount: U256::from(750_u64),
                    log_index: 2,
                },
            ]
        );
    }

    #[test]
    fn receipt_decode_yields_filter_and_unknown_program_failures() {
        let (claim_fees, claim_incentives, rules) = claim_rules();
        let senders = BTreeSet::new();

        // Wrong tokenId from allowed emitter -> E7105
        let wrong_id_log = DecodableLog {
            address: MANAGER,
            topics: vec![
                claim_fees.selector(),
                u256_topic(U256::from(8_u64)),
                addr_topic(HOLDER),
                addr_topic(QUOTE_TOKEN),
            ],
            data: u256_data(U256::from(100_u64)),
            log_index: 3,
            removed: false,
        };
        let err_id = decode_logs(Chain::Base, &rules, &[wrong_id_log], HOLDER, &senders)
            .expect_err("other token id must fail");
        assert_eq!(err_id.diag_code(), DiagCode::E7105);

        // Non-holder recipient from allowed emitter -> E7105
        let wrong_recip_log = DecodableLog {
            address: MANAGER,
            topics: vec![
                claim_fees.selector(),
                u256_topic(U256::from(7_u64)),
                addr_topic(OTHER),
                addr_topic(QUOTE_TOKEN),
            ],
            data: u256_data(U256::from(100_u64)),
            log_index: 4,
            removed: false,
        };
        let err_recip = decode_logs(Chain::Base, &rules, &[wrong_recip_log], HOLDER, &senders)
            .expect_err("non-holder recipient must fail");
        assert_eq!(err_recip.diag_code(), DiagCode::E7105);

        // Unknown programId -> E7105
        let unknown_prog = DecodableLog {
            address: MANAGER,
            topics: vec![
                claim_incentives.selector(),
                u256_topic(U256::from(7_u64)),
                addr_topic(HOLDER),
                u256_topic(U256::from(99_u64)),
            ],
            data: u256_data(U256::from(100_u64)),
            log_index: 5,
            removed: false,
        };
        let err_prog = decode_logs(Chain::Base, &rules, &[unknown_prog], HOLDER, &senders)
            .expect_err("unknown program id must fail");
        assert_eq!(err_prog.diag_code(), DiagCode::E7105);
    }

    #[test]
    fn receipt_decode_swap_surplus_per_token_excludes_booked_yields_and_non_senders() {
        let erc20_transfer =
            Event::parse("event Transfer(address indexed from, address indexed to, uint256 value)")
                .expect("Transfer event");

        let rules = ReceiptRules {
            binds: None,
            yields: vec![YieldRule {
                source: src("cl_lp"),
                policy: None,
                event: erc20_transfer,
                emitters: BTreeMap::from([(REWARD_TOKEN, POOL_A)]),
                filter: vec![
                    ("from".into(), AbiValue::Address(GAUGE)),
                    ("to".into(), AbiValue::Address(HOLDER)),
                ],
                asset_field: None, // log.emitter -> REWARD_TOKEN
                amount_field: "value".into(),
                native_alias: None,
                program_assets: BTreeMap::new(),
            }],
            outputs: vec![
                // Two buckets both swapping into REWARD_TOKEN in one router batch:
                OutputRule {
                    token: AssetId::erc20(Chain::Base, REWARD_TOKEN),
                    to: HOLDER,
                    bucket: BucketId(B256::repeat_byte(0x01)),
                    enforced_min: U256::from(100_u64),
                },
                OutputRule {
                    token: AssetId::erc20(Chain::Base, REWARD_TOKEN),
                    to: HOLDER,
                    bucket: BucketId(B256::repeat_byte(0x02)),
                    enforced_min: U256::from(200_u64),
                },
                // One bucket swapping into QUOTE_TOKEN whose output equals exact min (no surplus):
                OutputRule {
                    token: AssetId::erc20(Chain::Base, QUOTE_TOKEN),
                    to: HOLDER,
                    bucket: BucketId(B256::repeat_byte(0x03)),
                    enforced_min: U256::from(500_u64),
                },
            ],
        };

        let swap_senders = BTreeSet::from([ROUTER, POOL_A]);
        let logs = vec![
            // Claimed REWARD_TOKEN from GAUGE -> HOLDER (booked by YieldRule, must NOT enter SwapSurplus!)
            erc20_transfer_log(REWARD_TOKEN, GAUGE, HOLDER, U256::from(1_000_u64), 1),
            // Swap input transfer HOLDER -> ROUTER (must NOT trigger YieldRule FilterMismatch!)
            erc20_transfer_log(REWARD_TOKEN, HOLDER, ROUTER, U256::from(50_u64), 2),
            // Unrelated transfer from OTHER (not a swap sender) -> ignored by surplus
            erc20_transfer_log(QUOTE_TOKEN, OTHER, HOLDER, U256::from(9_999_u64), 3),
            // Two swap outputs delivering REWARD_TOKEN from swap senders: 150 + 185 = 335 > (100 + 200) -> surplus 35, lowest log_index 4
            erc20_transfer_log(REWARD_TOKEN, ROUTER, HOLDER, U256::from(150_u64), 4),
            erc20_transfer_log(REWARD_TOKEN, POOL_A, HOLDER, U256::from(185_u64), 7),
            // Swap output delivering exact min QUOTE_TOKEN (500 == 500 -> no surplus)
            erc20_transfer_log(QUOTE_TOKEN, ROUTER, HOLDER, U256::from(500_u64), 8),
        ];

        let decoded = decode_logs(Chain::Base, &rules, &logs, HOLDER, &swap_senders).expect("ok");
        assert_eq!(
            decoded.proceeds,
            vec![Proceed {
                source: src("cl_lp"),
                origin: POOL_A,
                asset: AssetId::erc20(Chain::Base, REWARD_TOKEN),
                amount: U256::from(1_000_u64),
                log_index: 1,
            }]
        );

        assert_eq!(
            decoded.surplus,
            vec![SwapSurplus {
                token: AssetId::erc20(Chain::Base, REWARD_TOKEN),
                amount: U256::from(35_u64),
                log_index: 4,
            }]
        );

        // Also test from_primitive convenience constructor.
        let prim = Log {
            address: REWARD_TOKEN,
            data: LogData::new_unchecked(
                vec![TRANSFER_TOPIC, addr_topic(ROUTER), addr_topic(HOLDER)],
                u256_data(U256::from(10_u64)),
            ),
        };
        let converted = DecodableLog::from_primitive(&prim, 12);
        assert_eq!(converted.address, REWARD_TOKEN);
        assert_eq!(converted.log_index, 12);
        assert!(!converted.removed);
        assert_eq!(converted.data, prim.data.data);
    }

    fn claim_fees_rule(
        source_name: &str,
        event: Event,
        filter: Vec<(String, AbiValue)>,
    ) -> YieldRule {
        YieldRule {
            source: src(source_name),
            policy: None,
            event,
            emitters: BTreeMap::from([(MANAGER, POOL_A)]),
            filter,
            asset_field: Some("token".into()),
            amount_field: "amount".into(),
            native_alias: None,
            program_assets: BTreeMap::new(),
        }
    }

    #[test]
    fn receipt_decode_multiple_yield_rules_share_payload_decode_and_detect_ambiguity() {
        let claim_fees = Event::parse(
            "event ClaimFees(uint256 indexed tokenId, address indexed recipient, address indexed token, uint256 amount)",
        )
        .expect("ClaimFees event");

        // Two rules share the exact same (emitter, topic0) differentiated by tokenId filter.
        let rules = ReceiptRules {
            binds: None,
            yields: vec![
                claim_fees_rule(
                    "pos_a",
                    claim_fees.clone(),
                    vec![
                        ("tokenId".into(), AbiValue::Uint(U256::from(1_u64), 256)),
                        ("recipient".into(), AbiValue::Address(HOLDER)),
                    ],
                ),
                claim_fees_rule(
                    "pos_b",
                    claim_fees.clone(),
                    vec![
                        ("tokenId".into(), AbiValue::Uint(U256::from(2_u64), 256)),
                        ("recipient".into(), AbiValue::Address(HOLDER)),
                    ],
                ),
            ],
            outputs: Vec::new(),
        };

        let logs = vec![
            DecodableLog {
                address: MANAGER,
                topics: vec![
                    claim_fees.selector(),
                    u256_topic(U256::from(2_u64)),
                    addr_topic(HOLDER),
                    addr_topic(QUOTE_TOKEN),
                ],
                data: u256_data(U256::from(250_u64)),
                log_index: 10,
                removed: false,
            },
            DecodableLog {
                address: MANAGER,
                topics: vec![
                    claim_fees.selector(),
                    u256_topic(U256::from(1_u64)),
                    addr_topic(HOLDER),
                    addr_topic(REWARD_TOKEN),
                ],
                data: u256_data(U256::from(125_u64)),
                log_index: 11,
                removed: false,
            },
        ];

        let decoded = decode_logs(Chain::Base, &rules, &logs, HOLDER, &BTreeSet::new())
            .expect("disambiguated");
        assert_eq!(decoded.proceeds.len(), 2);
        assert_eq!(
            decoded.proceeds.first().map(|p| (&p.source, p.amount)),
            Some((&src("pos_b"), U256::from(250_u64)))
        );
        assert_eq!(
            decoded.proceeds.get(1).map(|p| (&p.source, p.amount)),
            Some((&src("pos_a"), U256::from(125_u64)))
        );

        // Two overlapping rules matching the same log fail closed with AmbiguousYieldLog.
        let ambiguous_rules = ReceiptRules {
            binds: None,
            yields: vec![
                claim_fees_rule(
                    "pos_a",
                    claim_fees.clone(),
                    vec![("recipient".into(), AbiValue::Address(HOLDER))],
                ),
                claim_fees_rule(
                    "pos_b",
                    claim_fees,
                    vec![("recipient".into(), AbiValue::Address(HOLDER))],
                ),
            ],
            outputs: Vec::new(),
        };
        let err = decode_logs(
            Chain::Base,
            &ambiguous_rules,
            logs.get(..1).unwrap_or(&[]),
            HOLDER,
            &BTreeSet::new(),
        )
        .expect_err("ambiguous yield rules must fail");
        assert_eq!(err, DecodeError::AmbiguousYieldLog { log_index: 10 });
    }

    #[test]
    fn receipt_decode_surplus_single_pass_preserves_deterministic_asset_order() {
        let rules = ReceiptRules {
            binds: None,
            yields: Vec::new(),
            outputs: vec![
                OutputRule {
                    token: AssetId::erc20(Chain::Base, REWARD_TOKEN),
                    to: HOLDER,
                    bucket: BucketId(B256::repeat_byte(0x01)),
                    enforced_min: U256::from(100_u64),
                },
                OutputRule {
                    token: AssetId::erc20(Chain::Base, QUOTE_TOKEN),
                    to: HOLDER,
                    bucket: BucketId(B256::repeat_byte(0x02)),
                    enforced_min: U256::from(50_u64),
                },
                OutputRule {
                    token: AssetId::native(Chain::Base),
                    to: HOLDER,
                    bucket: BucketId(B256::repeat_byte(0x03)),
                    enforced_min: U256::from(10_u64),
                },
            ],
        };
        let senders = BTreeSet::from([ROUTER]);
        // Deliberately emit REWARD_TOKEN logs before QUOTE_TOKEN logs; output must stay sorted by AssetId.
        let logs = vec![
            erc20_transfer_log(REWARD_TOKEN, ROUTER, HOLDER, U256::from(120_u64), 9),
            erc20_transfer_log(QUOTE_TOKEN, ROUTER, HOLDER, U256::from(40_u64), 3),
            erc20_transfer_log(QUOTE_TOKEN, ROUTER, HOLDER, U256::from(35_u64), 5),
            erc20_transfer_log(REWARD_TOKEN, ROUTER, HOLDER, U256::from(5_u64), 2),
        ];

        let decoded = decode_logs(Chain::Base, &rules, &logs, HOLDER, &senders).expect("ok");
        let quote_asset = AssetId::erc20(Chain::Base, QUOTE_TOKEN);
        let reward_asset = AssetId::erc20(Chain::Base, REWARD_TOKEN);
        assert!(quote_asset < reward_asset, "QUOTE_TOKEN < REWARD_TOKEN");
        assert_eq!(
            decoded.surplus,
            vec![
                SwapSurplus {
                    token: quote_asset,
                    amount: U256::from(25_u64),
                    log_index: 3,
                },
                SwapSurplus {
                    token: reward_asset,
                    amount: U256::from(25_u64),
                    log_index: 2,
                },
            ]
        );
    }
}
