//! EVM revert decoding (`Error(string)`, `Panic(uint256)`, `HpmPostConditionGuard` custom errors,
//! and verified `ContractRegistry` ABIs via `alloy-dyn-abi`) plus ERC-20 / Safe / registry event
//! log decoding.

use alloy_dyn_abi::{DynSolValue, EventExt, JsonAbiExt};
use alloy_primitives::{Address, B256, Log, U256, b256};
use alloy_sol_types::{Panic, Revert, SolError, sol};
use hpm_domain::{ChainId, DecodedEventDto, DecodedRevert, SourceSpan};
use hpm_registry::ContractRegistry;

use crate::inspector::{SAFE_MODULE_FAILURE_TOPIC, SAFE_MODULE_SUCCESS_TOPIC};

sol! {
    /// Standard ERC-20 `Transfer` event.
    event Transfer(address indexed from, address indexed to, uint256 value);
    /// Standard ERC-20 `Approval` event.
    event Approval(address indexed owner, address indexed spender, uint256 value);

    // Canonical HpmPostConditionGuard custom errors (contracts/src/HpmPostConditionGuard.sol)
    error DeadlineExpired(uint256 nowTs, uint256 deadline);
    error ZeroAddressNotAllowed();
    error InvalidExpectedCodehash(address target);
    error EmptyContractCode(address target);
    error CodehashMismatch(address target, bytes32 expected, bytes32 actual);
    error BeaconProxyBindingUnverifiable(address proxy, bytes4 selector);
    error BeaconProxyMismatch(address proxy, address expectedBeacon, address actualBeacon);
    error BeaconImplementationCodehashMismatch(
        address beacon, address implementation, bytes32 expected, bytes32 actual
    );
    error DiamondFacetCodehashMismatch(
        address diamond, bytes4 selector, address facet, bytes32 expected, bytes32 actual
    );
    error MinBalanceNotMet(address token, address account, uint256 minExpected, uint256 actual);
    error MaxSpendExceeded(address token, address account, uint256 maxSpend, uint256 actualSpend);
    error MinDeltaNotMet(
        address token, address account, uint256 minIncrease, uint256 actualIncrease
    );
    error BalanceDecreasedWhenGainRequired(
        address token, address account, uint256 preBalance, uint256 postBalance, uint256 minIncrease
    );
    error InvalidDeltaBounds(
        address token, address account, uint256 minIncrease, uint256 maxDecrease
    );
    error ResidualAllowanceNonZero(
        address token, address owner, address spender, uint256 remaining
    );
    error HealthFactorTooLow(
        address pool, address account, uint256 minHealthFactor, uint256 actualHealthFactor
    );
    error MaxDebtExceeded(address market, address account, uint256 maxDebt, uint256 actualDebt);
    error ComptrollerLiquidityError(address comptroller, address account, uint256 errorCode);
    error AccountShortfallExceeded(
        address comptroller, address account, uint256 maxShortfall, uint256 actualShortfall
    );
    error MinLiquidityNotMet(
        address comptroller, address account, uint256 minLiquidity, uint256 actualLiquidity
    );
    error SnapshotMissing(address caller, address token, address account);
    error SnapshotBalanceTooLarge(address token, address account);
}

/// Decoded ERC-20 `Transfer(from, to, value)` log entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodedErc20Transfer {
    /// Emitting ERC-20 token contract address.
    pub token: Address,
    /// Sender address (`Address::ZERO` for mints).
    pub from: Address,
    /// Recipient address (`Address::ZERO` for burns).
    pub to: Address,
    /// Transferred smallest-unit amount.
    pub amount: U256,
}

/// Decoded ERC-20 `Approval(owner, spender, value)` log entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodedErc20Approval {
    /// Emitting ERC-20 token contract address.
    pub token: Address,
    /// Token owner.
    pub owner: Address,
    /// Approved spender.
    pub spender: Address,
    /// Approved smallest-unit allowance.
    pub amount: U256,
}

/// Compile-time topic0 for `Transfer(address,address,uint256)`.
pub const ERC20_TRANSFER_TOPIC: B256 =
    b256!("ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef");

/// Compile-time topic0 for `Approval(address,address,uint256)`.
pub const ERC20_APPROVAL_TOPIC: B256 =
    b256!("8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925");

/// Canonical topic0 for `Transfer(address,address,uint256)`.
#[must_use]
pub const fn erc20_transfer_topic() -> B256 {
    ERC20_TRANSFER_TOPIC
}

/// Canonical topic0 for `Approval(address,address,uint256)`.
#[must_use]
pub const fn erc20_approval_topic() -> B256 {
    ERC20_APPROVAL_TOPIC
}

/// Extracts all standard ERC-20 `Transfer` logs from committed transaction logs.
#[must_use]
pub fn extract_erc20_transfers(logs: &[Log]) -> Vec<DecodedErc20Transfer> {
    let transfer_sig = erc20_transfer_topic();
    let mut out = Vec::new();
    for log in logs {
        let log_topics = log.topics();
        if log_topics.len() == 3
            && log_topics.first().copied() == Some(transfer_sig)
            && log.data.data.len() >= 32
            && let (Some(t1), Some(t2), Some(word)) = (
                log_topics.get(1),
                log_topics.get(2),
                log.data.data.get(0..32),
            )
        {
            out.push(DecodedErc20Transfer {
                token: log.address,
                from: Address::from_word(*t1),
                to: Address::from_word(*t2),
                amount: U256::from_be_slice(word),
            });
        }
    }
    out
}

/// Extracts all standard ERC-20 `Approval` logs from committed transaction logs.
#[must_use]
pub fn extract_erc20_approvals(logs: &[Log]) -> Vec<DecodedErc20Approval> {
    let approval_sig = erc20_approval_topic();
    let mut out = Vec::new();
    for log in logs {
        let log_topics = log.topics();
        if log_topics.len() == 3
            && log_topics.first().copied() == Some(approval_sig)
            && log.data.data.len() >= 32
            && let (Some(t1), Some(t2), Some(word)) = (
                log_topics.get(1),
                log_topics.get(2),
                log.data.data.get(0..32),
            )
        {
            out.push(DecodedErc20Approval {
                token: log.address,
                owner: Address::from_word(*t1),
                spender: Address::from_word(*t2),
                amount: U256::from_be_slice(word),
            });
        }
    }
    out
}

/// Decodes raw EVM revert bytes against standard Solidity `Error(string)`, `Panic(uint256)`,
/// `HpmPostConditionGuard` custom errors, and verified `ContractRegistry` ABIs (`SPEC-03 §3.1`).
#[must_use]
pub fn decode_revert_data(
    target: Address,
    raw_data: &[u8],
    registry: Option<&ContractRegistry>,
    chain_id: ChainId,
    source_span: Option<SourceSpan>,
) -> DecodedRevert {
    let raw_data_hex = format!("0x{}", hex::encode(raw_data));
    let selector = raw_data
        .get(0..4)
        .map(|bytes| format!("0x{}", hex::encode(bytes)));

    if raw_data.is_empty() {
        return DecodedRevert {
            target,
            selector: None,
            reason: "execution reverted without revert data".to_owned(),
            raw_data_hex,
            source_span,
        };
    }

    let sel_bytes: Option<[u8; 4]> = raw_data.get(0..4).and_then(|s| s.try_into().ok());

    if let Some(sel) = sel_bytes {
        if sel == Revert::SELECTOR
            && let Ok(err) = Revert::abi_decode(raw_data)
        {
            return DecodedRevert {
                target,
                selector,
                reason: format!("Error({})", err.reason),
                raw_data_hex,
                source_span,
            };
        }

        if sel == Panic::SELECTOR
            && let Ok(panic) = Panic::abi_decode(raw_data)
        {
            let code_u64 = u64::try_from(panic.code).unwrap_or(u64::MAX);
            let label = solidity_panic_name(code_u64);
            return DecodedRevert {
                target,
                selector,
                reason: format!("Panic(0x{code_u64:02x}: {label})"),
                raw_data_hex,
                source_span,
            };
        }

        if let Some(guard_reason) = decode_post_condition_guard_error(sel, raw_data) {
            return DecodedRevert {
                target,
                selector,
                reason: guard_reason,
                raw_data_hex,
                source_span,
            };
        }

        if let Some(reg) = registry
            && let Some(abi_reason) =
                decode_registry_custom_error(reg, chain_id, target, sel, raw_data)
        {
            return DecodedRevert {
                target,
                selector,
                reason: abi_reason,
                raw_data_hex,
                source_span,
            };
        }
    }

    let fallback = selector.as_ref().map_or_else(
        || "execution reverted with short data".to_owned(),
        |sel| format!("custom revert ({sel})"),
    );
    DecodedRevert {
        target,
        selector,
        reason: fallback,
        raw_data_hex,
        source_span,
    }
}

/// Decodes a single EVM [`Log`] against well-known ERC-20 / Safe signatures and optional
/// `ContractRegistry` ABIs.
#[must_use]
pub fn decode_log_event(
    log: &Log,
    registry: Option<&ContractRegistry>,
    chain_id: ChainId,
) -> DecodedEventDto {
    let log_topics = log.topics();
    let Some(&event_sig) = log_topics.first() else {
        return DecodedEventDto {
            emitter: log.address,
            event_name: "AnonymousLog".to_owned(),
            summary: format!("data=0x{}", hex::encode(&log.data.data)),
        };
    };

    if event_sig == erc20_transfer_topic()
        && log_topics.len() == 3
        && log.data.data.len() >= 32
        && let (Some(t1), Some(t2), Some(word)) = (
            log_topics.get(1),
            log_topics.get(2),
            log.data.data.get(0..32),
        )
    {
        let from = Address::from_word(*t1);
        let to = Address::from_word(*t2);
        let val = U256::from_be_slice(word);
        return DecodedEventDto {
            emitter: log.address,
            event_name: "Transfer".to_owned(),
            summary: format!("from={from}, to={to}, value={val}"),
        };
    }

    if event_sig == erc20_approval_topic()
        && log_topics.len() == 3
        && log.data.data.len() >= 32
        && let (Some(t1), Some(t2), Some(word)) = (
            log_topics.get(1),
            log_topics.get(2),
            log.data.data.get(0..32),
        )
    {
        let owner = Address::from_word(*t1);
        let spender = Address::from_word(*t2);
        let val = U256::from_be_slice(word);
        return DecodedEventDto {
            emitter: log.address,
            event_name: "Approval".to_owned(),
            summary: format!("owner={owner}, spender={spender}, value={val}"),
        };
    }

    if event_sig == SAFE_MODULE_FAILURE_TOPIC {
        let module = log_topics
            .get(1)
            .map(|t| Address::from_word(*t))
            .or_else(|| log.data.data.get(12..32).map(Address::from_slice))
            .unwrap_or(Address::ZERO);
        return DecodedEventDto {
            emitter: log.address,
            event_name: "ExecutionFromModuleFailure".to_owned(),
            summary: format!("module={module}"),
        };
    }

    if event_sig == SAFE_MODULE_SUCCESS_TOPIC {
        let module = log_topics
            .get(1)
            .map(|t| Address::from_word(*t))
            .or_else(|| log.data.data.get(12..32).map(Address::from_slice))
            .unwrap_or(Address::ZERO);
        return DecodedEventDto {
            emitter: log.address,
            event_name: "ExecutionFromModuleSuccess".to_owned(),
            summary: format!("module={module}"),
        };
    }

    if let Some(reg) = registry
        && let Some(verified) = reg.get_by_address(chain_id, log.address)
    {
        for event in verified.events_for_topic0(event_sig) {
            if let Ok(decoded) = event.decode_log_parts(log_topics.iter().copied(), &log.data.data)
            {
                let mut parts = Vec::with_capacity(decoded.indexed.len() + decoded.body.len());
                for val in decoded.indexed.iter().chain(decoded.body.iter()) {
                    parts.push(format_dyn_sol_value(val));
                }
                return DecodedEventDto {
                    emitter: log.address,
                    event_name: String::from(event.name.as_str()),
                    summary: parts.join(", "),
                };
            }
        }
    }

    DecodedEventDto {
        emitter: log.address,
        event_name: format!("{event_sig}"),
        summary: format!(
            "topics={}, data_len={}",
            log_topics.len(),
            log.data.data.len()
        ),
    }
}

fn decode_registry_custom_error(
    registry: &ContractRegistry,
    chain_id: ChainId,
    target: Address,
    sel_bytes: [u8; 4],
    raw_data: &[u8],
) -> Option<String> {
    let verified = registry.get_by_address(chain_id, target)?;
    let err = verified.error_for_selector(sel_bytes)?;
    let decoded = err
        .abi_decode_input(raw_data.get(4..).unwrap_or_default())
        .ok()?;
    let args: Vec<String> = decoded.iter().map(format_dyn_sol_value).collect();
    Some(format!("{}({})", err.name, args.join(", ")))
}

#[expect(
    clippy::too_many_lines,
    reason = "single O(1) selector dispatch table across all 22 HpmPostConditionGuard custom errors"
)]
fn decode_post_condition_guard_error(sel: [u8; 4], raw: &[u8]) -> Option<String> {
    match sel {
        DeadlineExpired::SELECTOR => DeadlineExpired::abi_decode(raw).ok().map(|e| {
            format!(
                "DeadlineExpired(nowTs={}, deadline={})",
                e.nowTs, e.deadline
            )
        }),
        ZeroAddressNotAllowed::SELECTOR => ZeroAddressNotAllowed::abi_decode(raw)
            .ok()
            .map(|_| "ZeroAddressNotAllowed()".to_owned()),
        InvalidExpectedCodehash::SELECTOR => InvalidExpectedCodehash::abi_decode(raw)
            .ok()
            .map(|e| format!("InvalidExpectedCodehash(target={})", e.target)),
        EmptyContractCode::SELECTOR => EmptyContractCode::abi_decode(raw)
            .ok()
            .map(|e| format!("EmptyContractCode(target={})", e.target)),
        CodehashMismatch::SELECTOR => CodehashMismatch::abi_decode(raw).ok().map(|e| {
            format!(
                "CodehashMismatch(target={}, expected={}, actual={})",
                e.target, e.expected, e.actual
            )
        }),
        BeaconProxyBindingUnverifiable::SELECTOR => {
            BeaconProxyBindingUnverifiable::abi_decode(raw)
                .ok()
                .map(|e| {
                    format!(
                        "BeaconProxyBindingUnverifiable(proxy={}, selector={})",
                        e.proxy, e.selector
                    )
                })
        }
        BeaconProxyMismatch::SELECTOR => BeaconProxyMismatch::abi_decode(raw).ok().map(|e| {
            format!(
                "BeaconProxyMismatch(proxy={}, expectedBeacon={}, actualBeacon={})",
                e.proxy, e.expectedBeacon, e.actualBeacon
            )
        }),
        BeaconImplementationCodehashMismatch::SELECTOR => {
            BeaconImplementationCodehashMismatch::abi_decode(raw)
                .ok()
                .map(|e| {
                    format!(
                        "BeaconImplementationCodehashMismatch(beacon={}, implementation={}, expected={}, actual={})",
                        e.beacon, e.implementation, e.expected, e.actual
                    )
                })
        }
        DiamondFacetCodehashMismatch::SELECTOR => {
            DiamondFacetCodehashMismatch::abi_decode(raw)
                .ok()
                .map(|e| {
                    format!(
                        "DiamondFacetCodehashMismatch(diamond={}, selector={}, facet={}, expected={}, actual={})",
                        e.diamond, e.selector, e.facet, e.expected, e.actual
                    )
                })
        }
        MinBalanceNotMet::SELECTOR => MinBalanceNotMet::abi_decode(raw).ok().map(|e| {
            format!(
                "MinBalanceNotMet(token={}, account={}, minExpected={}, actual={})",
                e.token, e.account, e.minExpected, e.actual
            )
        }),
        MaxSpendExceeded::SELECTOR => MaxSpendExceeded::abi_decode(raw).ok().map(|e| {
            format!(
                "MaxSpendExceeded(token={}, account={}, maxSpend={}, actualSpend={})",
                e.token, e.account, e.maxSpend, e.actualSpend
            )
        }),
        MinDeltaNotMet::SELECTOR => MinDeltaNotMet::abi_decode(raw).ok().map(|e| {
            format!(
                "MinDeltaNotMet(token={}, account={}, minIncrease={}, actualIncrease={})",
                e.token, e.account, e.minIncrease, e.actualIncrease
            )
        }),
        BalanceDecreasedWhenGainRequired::SELECTOR => {
            BalanceDecreasedWhenGainRequired::abi_decode(raw)
                .ok()
                .map(|e| {
                    format!(
                        "BalanceDecreasedWhenGainRequired(token={}, account={}, preBalance={}, postBalance={}, minIncrease={})",
                        e.token, e.account, e.preBalance, e.postBalance, e.minIncrease
                    )
                })
        }
        InvalidDeltaBounds::SELECTOR => InvalidDeltaBounds::abi_decode(raw).ok().map(|e| {
            format!(
                "InvalidDeltaBounds(token={}, account={}, minIncrease={}, maxDecrease={})",
                e.token, e.account, e.minIncrease, e.maxDecrease
            )
        }),
        ResidualAllowanceNonZero::SELECTOR => {
            ResidualAllowanceNonZero::abi_decode(raw).ok().map(|e| {
                format!(
                    "ResidualAllowanceNonZero(token={}, owner={}, spender={}, remaining={})",
                    e.token, e.owner, e.spender, e.remaining
                )
            })
        }
        HealthFactorTooLow::SELECTOR => HealthFactorTooLow::abi_decode(raw).ok().map(|e| {
            format!(
                "HealthFactorTooLow(pool={}, account={}, minHealthFactor={}, actualHealthFactor={})",
                e.pool, e.account, e.minHealthFactor, e.actualHealthFactor
            )
        }),
        MaxDebtExceeded::SELECTOR => MaxDebtExceeded::abi_decode(raw).ok().map(|e| {
            format!(
                "MaxDebtExceeded(market={}, account={}, maxDebt={}, actualDebt={})",
                e.market, e.account, e.maxDebt, e.actualDebt
            )
        }),
        ComptrollerLiquidityError::SELECTOR => {
            ComptrollerLiquidityError::abi_decode(raw).ok().map(|e| {
                format!(
                    "ComptrollerLiquidityError(comptroller={}, account={}, errorCode={})",
                    e.comptroller, e.account, e.errorCode
                )
            })
        }
        AccountShortfallExceeded::SELECTOR => {
            AccountShortfallExceeded::abi_decode(raw).ok().map(|e| {
                format!(
                    "AccountShortfallExceeded(comptroller={}, account={}, maxShortfall={}, actualShortfall={})",
                    e.comptroller, e.account, e.maxShortfall, e.actualShortfall
                )
            })
        }
        MinLiquidityNotMet::SELECTOR => MinLiquidityNotMet::abi_decode(raw).ok().map(|e| {
            format!(
                "MinLiquidityNotMet(comptroller={}, account={}, minLiquidity={}, actualLiquidity={})",
                e.comptroller, e.account, e.minLiquidity, e.actualLiquidity
            )
        }),
        SnapshotMissing::SELECTOR => SnapshotMissing::abi_decode(raw).ok().map(|e| {
            format!(
                "SnapshotMissing(caller={}, token={}, account={})",
                e.caller, e.token, e.account
            )
        }),
        SnapshotBalanceTooLarge::SELECTOR => {
            SnapshotBalanceTooLarge::abi_decode(raw).ok().map(|e| {
                format!(
                    "SnapshotBalanceTooLarge(token={}, account={})",
                    e.token, e.account
                )
            })
        }
        _ => None,
    }
}

const fn solidity_panic_name(code: u64) -> &'static str {
    match code {
        0x00 => "GenericCompilerPanic",
        0x01 => "AssertionError",
        0x11 => "ArithmeticOverflowUnderflow",
        0x12 => "DivisionOrModuloByZero",
        0x21 => "InvalidEnumValue",
        0x22 => "InvalidStorageByteArray",
        0x31 => "PopOnEmptyArray",
        0x32 => "ArrayIndexOutOfBounds",
        0x41 => "OutOfMemory",
        0x51 => "ZeroInitializedFunctionPointer",
        _ => "UnknownPanic",
    }
}

fn format_dyn_sol_value(val: &DynSolValue) -> String {
    match val {
        DynSolValue::Bool(b) => b.to_string(),
        DynSolValue::Int(i, _) => i.to_string(),
        DynSolValue::Uint(u, _) => u.to_string(),
        DynSolValue::Address(a) => a.to_checksum(None),
        DynSolValue::FixedBytes(word, len) => {
            let slice = word.as_slice().get(0..*len).unwrap_or(word.as_slice());
            format!("0x{}", hex::encode(slice))
        }
        DynSolValue::Bytes(b) => format!("0x{}", hex::encode(b)),
        DynSolValue::String(s) => format!("\"{s}\""),
        DynSolValue::Array(items) | DynSolValue::FixedArray(items) => {
            let inner: Vec<String> = items.iter().map(format_dyn_sol_value).collect();
            format!("[{}]", inner.join(", "))
        }
        other => {
            if let DynSolValue::Function(f) = other {
                format!("0x{}", hex::encode(f.as_slice()))
            } else {
                other
                    .as_tuple()
                    .or_else(|| other.as_custom_struct().map(|(_, _, items)| items))
                    .map_or_else(String::new, |items| {
                        let inner: Vec<String> = items.iter().map(format_dyn_sol_value).collect();
                        format!("({})", inner.join(", "))
                    })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, U256, keccak256};
    use alloy_sol_types::SolError;
    use hpm_domain::ChainId;

    use super::{
        DeadlineExpired, MinBalanceNotMet, SnapshotBalanceTooLarge, decode_revert_data,
        erc20_approval_topic, erc20_transfer_topic,
    };

    #[test]
    fn erc20_const_topics_match_keccak256() {
        assert_eq!(
            erc20_transfer_topic(),
            keccak256(b"Transfer(address,address,uint256)"),
            "ERC20_TRANSFER_TOPIC must match runtime keccak256"
        );
        assert_eq!(
            erc20_approval_topic(),
            keccak256(b"Approval(address,address,uint256)"),
            "ERC20_APPROVAL_TOPIC must match runtime keccak256"
        );
    }

    #[test]
    fn post_condition_guard_selector_dispatch_decodes_errors() {
        let target = Address::repeat_byte(0x11);
        let raw_dl = DeadlineExpired {
            nowTs: U256::from(200u64),
            deadline: U256::from(100u64),
        }
        .abi_encode();
        let dec_dl = decode_revert_data(target, &raw_dl, None, ChainId(1), None);
        assert_eq!(dec_dl.reason, "DeadlineExpired(nowTs=200, deadline=100)");

        let raw_min = MinBalanceNotMet {
            token: Address::repeat_byte(0x22),
            account: Address::repeat_byte(0x33),
            minExpected: U256::from(500u64),
            actual: U256::from(400u64),
        }
        .abi_encode();
        let dec_min = decode_revert_data(target, &raw_min, None, ChainId(1), None);
        assert!(
            dec_min.reason.starts_with("MinBalanceNotMet("),
            "expected MinBalanceNotMet, got {}",
            dec_min.reason
        );

        let raw_snap = SnapshotBalanceTooLarge {
            token: Address::repeat_byte(0x44),
            account: Address::repeat_byte(0x55),
        }
        .abi_encode();
        let dec_snap = decode_revert_data(target, &raw_snap, None, ChainId(1), None);
        assert!(
            dec_snap.reason.starts_with("SnapshotBalanceTooLarge("),
            "expected SnapshotBalanceTooLarge, got {}",
            dec_snap.reason
        );
    }
}
