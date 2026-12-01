//! EVM revert decoding (`Error(string)`, `Panic(uint256)`, `HpmPostConditionGuard` custom errors,
//! and verified `ContractRegistry` ABIs via `alloy-dyn-abi`) plus ERC-20 / Safe / registry event
//! log decoding.

use alloy_dyn_abi::{DynSolValue, EventExt, JsonAbiExt};
use alloy_primitives::{Address, B256, Log, U256, keccak256};
use alloy_sol_types::{Panic, Revert, SolError, sol};
use hpm_domain::{ChainId, DecodedEventDto, DecodedRevert, SourceSpan};
use hpm_registry::ContractRegistry;

use crate::inspector::{safe_module_failure_topic, safe_module_success_topic};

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

/// Canonical topic0 for `Transfer(address,address,uint256)`.
#[must_use]
pub fn erc20_transfer_topic() -> B256 {
    keccak256(b"Transfer(address,address,uint256)")
}

/// Canonical topic0 for `Approval(address,address,uint256)`.
#[must_use]
pub fn erc20_approval_topic() -> B256 {
    keccak256(b"Approval(address,address,uint256)")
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

    if let Ok(err) = Revert::abi_decode(raw_data) {
        return DecodedRevert {
            target,
            selector,
            reason: format!("Error({})", err.reason),
            raw_data_hex,
            source_span,
        };
    }

    if let Ok(panic) = Panic::abi_decode(raw_data) {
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

    if let Some(guard_reason) = decode_post_condition_guard_error(raw_data) {
        return DecodedRevert {
            target,
            selector,
            reason: guard_reason,
            raw_data_hex,
            source_span,
        };
    }

    if let Some(reg) = registry
        && let Some(abi_reason) = decode_registry_custom_error(reg, chain_id, target, raw_data)
    {
        return DecodedRevert {
            target,
            selector,
            reason: abi_reason,
            raw_data_hex,
            source_span,
        };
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

    if event_sig == safe_module_failure_topic() {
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

    if event_sig == safe_module_success_topic() {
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
        for event in verified.abi.events() {
            if event.selector() == event_sig
                && let Ok(decoded) =
                    event.decode_log_parts(log_topics.iter().copied(), &log.data.data)
            {
                let mut parts = Vec::new();
                for val in decoded.indexed.iter().chain(decoded.body.iter()) {
                    parts.push(format_dyn_sol_value(val));
                }
                return DecodedEventDto {
                    emitter: log.address,
                    event_name: event.name.clone(),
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
    raw_data: &[u8],
) -> Option<String> {
    let sel_bytes: [u8; 4] = raw_data.get(0..4)?.try_into().ok()?;
    let verified = registry.get_by_address(chain_id, target)?;
    for err in verified.abi.errors() {
        if err.selector().as_slice() == sel_bytes.as_slice()
            && let Ok(decoded) = err.abi_decode_input(raw_data.get(4..).unwrap_or_default())
        {
            let args: Vec<String> = decoded.iter().map(format_dyn_sol_value).collect();
            return Some(format!("{}({})", err.name, args.join(", ")));
        }
    }
    None
}

fn decode_post_condition_guard_error(raw: &[u8]) -> Option<String> {
    decode_guard_identity_error(raw).or_else(|| decode_guard_balance_and_lending_error(raw))
}

fn decode_guard_identity_error(raw: &[u8]) -> Option<String> {
    if let Ok(e) = DeadlineExpired::abi_decode(raw) {
        return Some(format!(
            "DeadlineExpired(nowTs={}, deadline={})",
            e.nowTs, e.deadline
        ));
    }
    if ZeroAddressNotAllowed::abi_decode(raw).is_ok() {
        return Some("ZeroAddressNotAllowed()".to_owned());
    }
    if let Ok(e) = InvalidExpectedCodehash::abi_decode(raw) {
        return Some(format!("InvalidExpectedCodehash(target={})", e.target));
    }
    if let Ok(e) = EmptyContractCode::abi_decode(raw) {
        return Some(format!("EmptyContractCode(target={})", e.target));
    }
    if let Ok(e) = CodehashMismatch::abi_decode(raw) {
        return Some(format!(
            "CodehashMismatch(target={}, expected={}, actual={})",
            e.target, e.expected, e.actual
        ));
    }
    if let Ok(e) = BeaconProxyBindingUnverifiable::abi_decode(raw) {
        return Some(format!(
            "BeaconProxyBindingUnverifiable(proxy={}, selector={})",
            e.proxy, e.selector
        ));
    }
    if let Ok(e) = BeaconProxyMismatch::abi_decode(raw) {
        return Some(format!(
            "BeaconProxyMismatch(proxy={}, expectedBeacon={}, actualBeacon={})",
            e.proxy, e.expectedBeacon, e.actualBeacon
        ));
    }
    if let Ok(e) = BeaconImplementationCodehashMismatch::abi_decode(raw) {
        return Some(format!(
            "BeaconImplementationCodehashMismatch(beacon={}, implementation={}, expected={}, actual={})",
            e.beacon, e.implementation, e.expected, e.actual
        ));
    }
    if let Ok(e) = DiamondFacetCodehashMismatch::abi_decode(raw) {
        return Some(format!(
            "DiamondFacetCodehashMismatch(diamond={}, selector={}, facet={}, expected={}, actual={})",
            e.diamond, e.selector, e.facet, e.expected, e.actual
        ));
    }
    None
}

fn decode_guard_balance_and_lending_error(raw: &[u8]) -> Option<String> {
    if let Ok(e) = MinBalanceNotMet::abi_decode(raw) {
        return Some(format!(
            "MinBalanceNotMet(token={}, account={}, minExpected={}, actual={})",
            e.token, e.account, e.minExpected, e.actual
        ));
    }
    if let Ok(e) = MaxSpendExceeded::abi_decode(raw) {
        return Some(format!(
            "MaxSpendExceeded(token={}, account={}, maxSpend={}, actualSpend={})",
            e.token, e.account, e.maxSpend, e.actualSpend
        ));
    }
    if let Ok(e) = MinDeltaNotMet::abi_decode(raw) {
        return Some(format!(
            "MinDeltaNotMet(token={}, account={}, minIncrease={}, actualIncrease={})",
            e.token, e.account, e.minIncrease, e.actualIncrease
        ));
    }
    if let Ok(e) = BalanceDecreasedWhenGainRequired::abi_decode(raw) {
        return Some(format!(
            "BalanceDecreasedWhenGainRequired(token={}, account={}, preBalance={}, postBalance={}, minIncrease={})",
            e.token, e.account, e.preBalance, e.postBalance, e.minIncrease
        ));
    }
    if let Ok(e) = InvalidDeltaBounds::abi_decode(raw) {
        return Some(format!(
            "InvalidDeltaBounds(token={}, account={}, minIncrease={}, maxDecrease={})",
            e.token, e.account, e.minIncrease, e.maxDecrease
        ));
    }
    if let Ok(e) = ResidualAllowanceNonZero::abi_decode(raw) {
        return Some(format!(
            "ResidualAllowanceNonZero(token={}, owner={}, spender={}, remaining={})",
            e.token, e.owner, e.spender, e.remaining
        ));
    }
    if let Ok(e) = HealthFactorTooLow::abi_decode(raw) {
        return Some(format!(
            "HealthFactorTooLow(pool={}, account={}, minHealthFactor={}, actualHealthFactor={})",
            e.pool, e.account, e.minHealthFactor, e.actualHealthFactor
        ));
    }
    if let Ok(e) = MaxDebtExceeded::abi_decode(raw) {
        return Some(format!(
            "MaxDebtExceeded(market={}, account={}, maxDebt={}, actualDebt={})",
            e.market, e.account, e.maxDebt, e.actualDebt
        ));
    }
    if let Ok(e) = ComptrollerLiquidityError::abi_decode(raw) {
        return Some(format!(
            "ComptrollerLiquidityError(comptroller={}, account={}, errorCode={})",
            e.comptroller, e.account, e.errorCode
        ));
    }
    if let Ok(e) = AccountShortfallExceeded::abi_decode(raw) {
        return Some(format!(
            "AccountShortfallExceeded(comptroller={}, account={}, maxShortfall={}, actualShortfall={})",
            e.comptroller, e.account, e.maxShortfall, e.actualShortfall
        ));
    }
    if let Ok(e) = MinLiquidityNotMet::abi_decode(raw) {
        return Some(format!(
            "MinLiquidityNotMet(comptroller={}, account={}, minLiquidity={}, actualLiquidity={})",
            e.comptroller, e.account, e.minLiquidity, e.actualLiquidity
        ));
    }
    if let Ok(e) = SnapshotMissing::abi_decode(raw) {
        return Some(format!(
            "SnapshotMissing(caller={}, token={}, account={})",
            e.caller, e.token, e.account
        ));
    }
    if let Ok(e) = SnapshotBalanceTooLarge::abi_decode(raw) {
        return Some(format!(
            "SnapshotBalanceTooLarge(token={}, account={})",
            e.token, e.account
        ));
    }
    None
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
        DynSolValue::Tuple(items) => {
            let inner: Vec<String> = items.iter().map(format_dyn_sol_value).collect();
            format!("({})", inner.join(", "))
        }
        DynSolValue::Function(f) => format!("0x{}", hex::encode(f.as_slice())),
    }
}
