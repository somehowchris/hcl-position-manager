//! Public Multicall3 can be called by anyone, so it cannot hold token spending authority.

use alloy_primitives::{Address, U256};
use alloy_sol_types::{SolCall, sol};
use hpm_domain::DiagCode;

use crate::error::LoweringError;
use crate::multicall3::{
    ERC20_APPROVE_SELECTOR, ERC20_TRANSFER_FROM_SELECTOR, ERC20_TRANSFER_SELECTOR,
    MULTICALL3_ADDRESS,
};
use crate::spec::{ArgMutability, CallArg, LoweringCall};
use crate::swap_batch::PERMIT2_APPROVE_SELECTOR;

sol! {
    struct PermitDetails {
        address token;
        uint160 amount;
        uint48 expiration;
        uint48 nonce;
    }
    struct PermitSingle {
        PermitDetails details;
        address spender;
        uint256 sigDeadline;
    }
    struct PermitBatch {
        PermitDetails[] details;
        address spender;
        uint256 sigDeadline;
    }
    function permit(address owner, PermitSingle permitSingle, bytes signature);
    function permit(address owner, PermitBatch permitBatch, bytes signature);
    function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s);
    function permit(address holder, address spender, uint256 nonce, uint256 expiry, bool allowed, uint8 v, bytes32 r, bytes32 s);

    struct TokenPermissions {
        address token;
        uint256 amount;
    }
    struct PermitTransferFrom {
        TokenPermissions permitted;
        uint256 nonce;
        uint256 deadline;
    }
    struct PermitBatchTransferFrom {
        TokenPermissions[] permitted;
        uint256 nonce;
        uint256 deadline;
    }
    struct SignatureTransferDetails {
        address to;
        uint256 requestedAmount;
    }
    struct Permit2AllowanceTransfer {
        address from;
        address to;
        uint160 amount;
        address token;
    }
    interface IPermit2Move {
        function transferFrom(address from, address to, uint160 amount, address token);
        function transferFrom(Permit2AllowanceTransfer[] transfers);
    }
    function permitTransferFrom(PermitTransferFrom permit, SignatureTransferDetails transferDetails, address owner, bytes signature);
    function permitTransferFrom(PermitBatchTransferFrom permit, SignatureTransferDetails[] transferDetails, address owner, bytes signature);
    function permitWitnessTransferFrom(PermitTransferFrom permit, SignatureTransferDetails transferDetails, address owner, bytes32 witness, string witnessTypeString, bytes signature);
    function permitWitnessTransferFrom(PermitBatchTransferFrom permit, SignatureTransferDetails[] transferDetails, address owner, bytes32 witness, string witnessTypeString, bytes signature);
}

enum SpenderField {
    Word(usize),
    PermitBatch,
}

const fn approval_spender(selector: [u8; 4]) -> Option<SpenderField> {
    match selector {
        // ERC-20 approve, increaseAllowance, and ERC-721/ERC-1155 setApprovalForAll(address,bool)
        ERC20_APPROVE_SELECTOR | [0x39, 0x50, 0x93, 0x51] | [0xa2, 0x2c, 0xb4, 0x65] => {
            Some(SpenderField::Word(0))
        }
        PERMIT2_APPROVE_SELECTOR | permit_2Call::SELECTOR | permit_3Call::SELECTOR => {
            Some(SpenderField::Word(1))
        }
        permit_0Call::SELECTOR => Some(SpenderField::Word(5)),
        permit_1Call::SELECTOR => Some(SpenderField::PermitBatch),
        _ => None,
    }
}

/// Permit2 signature transfer binds its spender to the immediate caller.
pub(crate) const fn is_signature_transfer(selector: [u8; 4]) -> bool {
    matches!(
        selector,
        permitTransferFrom_0Call::SELECTOR
            | permitTransferFrom_1Call::SELECTOR
            | permitWitnessTransferFrom_0Call::SELECTOR
            | permitWitnessTransferFrom_1Call::SELECTOR
    )
}

pub(crate) fn public_multicall3_refusal(index: usize) -> LoweringError {
    LoweringError::PolicyViolation {
        code: DiagCode::E5005,
        detail: format!(
            "call #{index} cannot give public Multicall3 token custody or spending authority"
        ),
    }
}

fn has_public_spender(word: &[u8]) -> bool {
    word.get(12..32) == Some(MULTICALL3_ADDRESS.as_slice())
}

fn read_abi_usize(slice: &[u8], offset: usize) -> Option<usize> {
    const USIZE_BYTES: usize = size_of::<usize>();
    const ZERO_PREFIX: usize = 32usize.saturating_sub(USIZE_BYTES);
    let end = offset.checked_add(32)?;
    let word = slice.get(offset..end)?;
    let prefix = word.get(..ZERO_PREFIX)?;
    if prefix.iter().any(|&b| b != 0) {
        return None;
    }
    let tail = word.last_chunk::<USIZE_BYTES>()?;
    Some(usize::from_be_bytes(*tail))
}

fn read_abi_word(slice: &[u8], offset: usize) -> Option<&[u8; 32]> {
    let end = offset.checked_add(32)?;
    slice.get(offset..end)?.first_chunk::<32>()
}

fn read_abi_bytes_at(params: &[u8], head_offset: usize) -> Option<&[u8]> {
    let tail_offset = read_abi_usize(params, head_offset)?;
    let tail = params.get(tail_offset..)?;
    let len = read_abi_usize(tail, 0)?;
    let end = 32usize.checked_add(len)?;
    tail.get(32..end)
}

fn is_valid_abi_string_at(params: &[u8], head_offset: usize) -> bool {
    read_abi_bytes_at(params, head_offset).is_some_and(|raw| core::str::from_utf8(raw).is_ok())
}

/// Zero-allocation validator for `IPermit2Move::transferFrom(Permit2AllowanceTransfer[])`,
/// matching `abi_decode_validate` + `transfers.iter().any(|t| t.to == MULTICALL3_ADDRESS)`.
fn is_unsafe_permit2_allowance_batch(params: &[u8]) -> bool {
    let Some(arr_offset) = read_abi_usize(params, 0) else {
        return true;
    };
    let Some(arr_buf) = params.get(arr_offset..) else {
        return true;
    };
    let Some(count) = read_abi_usize(arr_buf, 0) else {
        return true;
    };
    let Some(byte_len) = count.checked_mul(128) else {
        return true;
    };
    let Some(body) = arr_buf.get(32..).and_then(|rest| rest.get(..byte_len)) else {
        return true;
    };
    let (entries, _) = body.as_chunks::<128>();
    for entry in entries {
        let (words, _) = entry.as_chunks::<32>();
        let [from, to, amount, token] = words else {
            return true;
        };
        if !is_canonical_160_bit_word(from)
            || !is_canonical_160_bit_word(to)
            || !is_canonical_160_bit_word(amount)
            || !is_canonical_160_bit_word(token)
            || has_public_spender(to)
        {
            return true;
        }
    }
    false
}

enum PermitBatchCheck {
    /// Self-contained valid `PermitBatchTransferFrom` tuple with canonical token addresses.
    Valid,
    /// Contains a non-canonical 160-bit `TokenPermissions.token` word (guaranteed invalid).
    InvalidWord,
    /// Truncated or offset/count extends past the inspected slice.
    Incomplete,
}

fn check_permit_batch_tuple(buf: &[u8]) -> PermitBatchCheck {
    if buf.len() < 96 {
        return PermitBatchCheck::Incomplete;
    }
    let Some(perm_offset) = read_abi_usize(buf, 0) else {
        return PermitBatchCheck::Incomplete;
    };
    let Some(perm_arr) = buf.get(perm_offset..) else {
        return PermitBatchCheck::Incomplete;
    };
    let Some(count) = read_abi_usize(perm_arr, 0) else {
        return PermitBatchCheck::Incomplete;
    };
    let Some(byte_len) = count.checked_mul(64) else {
        return PermitBatchCheck::Incomplete;
    };
    let Some(body) = perm_arr.get(32..).and_then(|rest| rest.get(..byte_len)) else {
        return PermitBatchCheck::Incomplete;
    };
    let (entries, _) = body.as_chunks::<64>();
    for entry in entries {
        let Some(token) = entry.first_chunk::<32>() else {
            return PermitBatchCheck::Incomplete;
        };
        if !is_canonical_160_bit_word(token) {
            return PermitBatchCheck::InvalidWord;
        }
    }
    PermitBatchCheck::Valid
}

enum TransferDetailsCheck {
    /// Self-contained valid `SignatureTransferDetails[]` with no public `Multicall3` recipient.
    Safe,
    /// Contains a non-canonical recipient word or delivers to public `Multicall3`.
    Unsafe,
    /// Truncated or length extends past the inspected slice.
    Incomplete,
}

fn check_signature_transfer_details_array(arr_buf: &[u8]) -> TransferDetailsCheck {
    let Some(count) = read_abi_usize(arr_buf, 0) else {
        return TransferDetailsCheck::Incomplete;
    };
    let Some(byte_len) = count.checked_mul(64) else {
        return TransferDetailsCheck::Incomplete;
    };
    let Some(body) = arr_buf.get(32..).and_then(|rest| rest.get(..byte_len)) else {
        return TransferDetailsCheck::Incomplete;
    };
    let (entries, _) = body.as_chunks::<64>();
    for entry in entries {
        let Some(to) = entry.first_chunk::<32>() else {
            return TransferDetailsCheck::Incomplete;
        };
        if !is_canonical_160_bit_word(to) || has_public_spender(to) {
            return TransferDetailsCheck::Unsafe;
        }
    }
    TransferDetailsCheck::Safe
}

fn is_unsafe_permit_single_head(params: &[u8]) -> bool {
    let (Some(token), Some(to), Some(owner)) = (
        read_abi_word(params, 0),
        read_abi_word(params, 128),
        read_abi_word(params, 192),
    ) else {
        return true;
    };
    !is_canonical_160_bit_word(token)
        || !is_canonical_160_bit_word(to)
        || !is_canonical_160_bit_word(owner)
        || has_public_spender(to)
}

fn is_unsafe_permit_batch_params(
    params: &[u8],
    sig_head_offset: usize,
    witness_str_head_offset: Option<usize>,
) -> bool {
    let (Some(permit_offset), Some(details_offset), Some(owner)) = (
        read_abi_usize(params, 0),
        read_abi_usize(params, 32),
        read_abi_word(params, 64),
    ) else {
        return true;
    };
    if !is_canonical_160_bit_word(owner) {
        return true;
    }
    if let Some(str_offset) = witness_str_head_offset
        && !is_valid_abi_string_at(params, str_offset)
    {
        return true;
    }
    if read_abi_bytes_at(params, sig_head_offset).is_none() {
        return true;
    }
    let Some(permit_buf) = params.get(permit_offset..) else {
        return true;
    };
    if !matches!(
        check_permit_batch_tuple(permit_buf),
        PermitBatchCheck::Valid
    ) {
        return true;
    }
    let Some(details_buf) = params.get(details_offset..) else {
        return true;
    };
    !matches!(
        check_signature_transfer_details_array(details_buf),
        TransferDetailsCheck::Safe
    )
}

pub(crate) fn unsafe_approval_calldata(target: Address, caller: Address, data: &[u8]) -> bool {
    let Some((&selector, params)) = data.split_first_chunk::<4>() else {
        return false;
    };
    if let Some(index) = transfer_recipient_word(selector)
        && params
            .as_chunks::<32>()
            .0
            .get(index)
            .is_some_and(|word| has_public_spender(word))
    {
        return true;
    }
    if selector == IPermit2Move::transferFrom_1Call::SELECTOR {
        return is_unsafe_permit2_allowance_batch(params);
    }
    let Some(field) = approval_spender(selector) else {
        if !is_signature_transfer(selector) {
            return false;
        }
        return target == MULTICALL3_ADDRESS
            || caller == MULTICALL3_ADDRESS
            || signature_transfer_recipient_is_public(selector, params);
    };
    let (words, _) = params.as_chunks::<32>();
    let word = match field {
        SpenderField::Word(index) => words.get(index).map(<[u8; 32]>::as_slice),
        SpenderField::PermitBatch => {
            let batch = words
                .get(1)
                .and_then(|word| usize::try_from(U256::from_be_bytes(*word)).ok())
                .and_then(|offset| params.get(offset..));
            batch.and_then(|tuple| tuple.get(32..64))
        }
    };
    target == MULTICALL3_ADDRESS || word.is_none_or(has_public_spender)
}

const fn transfer_recipient_word(selector: [u8; 4]) -> Option<usize> {
    match selector {
        ERC20_TRANSFER_SELECTOR => Some(0),
        ERC20_TRANSFER_FROM_SELECTOR | IPermit2Move::transferFrom_0Call::SELECTOR => Some(1),
        _ => None,
    }
}

fn signature_transfer_recipient_is_public(selector: [u8; 4], params: &[u8]) -> bool {
    match selector {
        permitTransferFrom_0Call::SELECTOR => {
            is_unsafe_permit_single_head(params) || read_abi_bytes_at(params, 224).is_none()
        }
        permitTransferFrom_1Call::SELECTOR => is_unsafe_permit_batch_params(params, 96, None),
        permitWitnessTransferFrom_0Call::SELECTOR => {
            is_unsafe_permit_single_head(params)
                || !is_valid_abi_string_at(params, 256)
                || read_abi_bytes_at(params, 288).is_none()
        }
        permitWitnessTransferFrom_1Call::SELECTOR => {
            is_unsafe_permit_batch_params(params, 160, Some(128))
        }
        _ => false,
    }
}

pub(crate) const fn has_packed_token_recipients(selector: [u8; 4]) -> bool {
    is_signature_transfer(selector)
        || matches!(selector, IPermit2Move::transferFrom_1Call::SELECTOR)
}

fn is_canonical_160_bit_word(word: &[u8; 32]) -> bool {
    word.first_chunk::<12>()
        .is_some_and(|prefix| *prefix == [0u8; 12])
}

fn check_packed_allowance_batch_tail(data: &[u8]) -> Option<bool> {
    let (words, rem) = data.as_chunks::<32>();
    if !rem.is_empty() {
        return None;
    }
    let (count_word, body) = words.split_first()?;
    let count = usize::try_from(U256::from_be_bytes(*count_word)).ok()?;
    if count.checked_mul(4) != Some(body.len()) {
        return None;
    }
    let (entries, _) = body.as_chunks::<4>();
    for [from, to, amount, token] in entries {
        if !is_canonical_160_bit_word(from)
            || !is_canonical_160_bit_word(to)
            || !is_canonical_160_bit_word(amount)
            || !is_canonical_160_bit_word(token)
            || has_public_spender(to)
        {
            return Some(true);
        }
    }
    Some(false)
}

fn check_packed_batch_args(
    permit_tail: &[u8],
    details_tail: &[u8],
    owner: &[u8; 32],
    witness_type: Option<&[u8]>,
) -> Option<bool> {
    if !is_canonical_160_bit_word(owner)
        || witness_type.is_some_and(|raw| core::str::from_utf8(raw).is_err())
    {
        return Some(true);
    }
    match (
        check_permit_batch_tuple(permit_tail),
        check_signature_transfer_details_array(details_tail),
    ) {
        (PermitBatchCheck::Valid, TransferDetailsCheck::Safe) => Some(false),
        (PermitBatchCheck::InvalidWord, _) | (_, TransferDetailsCheck::Unsafe) => Some(true),
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum PermitWitnessMode {
    Plain,
    WithWitness,
}

fn check_packed_single_args(args: &[CallArg], mode: PermitWitnessMode) -> Option<bool> {
    if matches!(mode, PermitWitnessMode::WithWitness) {
        let [
            CallArg::StaticWord { word: token, .. },
            CallArg::StaticWord { .. },
            CallArg::StaticWord { .. },
            CallArg::StaticWord { .. },
            CallArg::StaticWord { word: to, .. },
            CallArg::StaticWord { .. },
            CallArg::StaticWord { word: owner, .. },
            CallArg::StaticWord { .. },
            CallArg::DynamicBytes {
                data: witness_type, ..
            },
            CallArg::DynamicBytes { .. },
        ] = args
        else {
            return None;
        };
        return Some(
            !is_canonical_160_bit_word(&token.0)
                || !is_canonical_160_bit_word(&to.0)
                || !is_canonical_160_bit_word(&owner.0)
                || core::str::from_utf8(witness_type).is_err()
                || has_public_spender(to.as_slice()),
        );
    }
    let [
        CallArg::StaticWord { word: token, .. },
        CallArg::StaticWord { .. },
        CallArg::StaticWord { .. },
        CallArg::StaticWord { .. },
        CallArg::StaticWord { word: to, .. },
        CallArg::StaticWord { .. },
        CallArg::StaticWord { word: owner, .. },
        CallArg::DynamicBytes { .. },
    ] = args
    else {
        return None;
    };
    Some(
        !is_canonical_160_bit_word(&token.0)
            || !is_canonical_160_bit_word(&to.0)
            || !is_canonical_160_bit_word(&owner.0)
            || has_public_spender(to.as_slice()),
    )
}

/// Checks whether a Permit2 packed-recipient call (`transferFrom(Permit2AllowanceTransfer[])` or
/// `permit[Witness]TransferFrom`) transfers to public `Multicall3` or is malformed, inspecting
/// `call.args` directly without round-trip encode -> ABI-decode allocations on canonical shapes.
pub(crate) fn has_unsafe_packed_token_recipients(call: &LoweringCall, selector: [u8; 4]) -> bool {
    if call.target == MULTICALL3_ADDRESS {
        return true;
    }
    if call.args.iter().any(|arg| {
        matches!(
            arg,
            CallArg::RuntimeReturn { .. } | CallArg::AfterReceiptRef { .. }
        )
    }) {
        return true;
    }

    if call.selector == Some(selector) {
        let direct = match selector {
            IPermit2Move::transferFrom_1Call::SELECTOR => {
                if let [CallArg::AbiEncodedDynamicTail { data, .. }] = call.args.as_slice() {
                    check_packed_allowance_batch_tail(data)
                } else {
                    None
                }
            }
            permitTransferFrom_0Call::SELECTOR => {
                check_packed_single_args(&call.args, PermitWitnessMode::Plain)
            }
            permitWitnessTransferFrom_0Call::SELECTOR => {
                check_packed_single_args(&call.args, PermitWitnessMode::WithWitness)
            }
            permitTransferFrom_1Call::SELECTOR => {
                if let [
                    CallArg::AbiEncodedDynamicTail {
                        data: permit_tail, ..
                    },
                    CallArg::AbiEncodedDynamicTail {
                        data: details_tail, ..
                    },
                    CallArg::StaticWord { word: owner, .. },
                    CallArg::DynamicBytes { .. },
                ] = call.args.as_slice()
                {
                    check_packed_batch_args(permit_tail, details_tail, &owner.0, None)
                } else {
                    None
                }
            }
            permitWitnessTransferFrom_1Call::SELECTOR => {
                if let [
                    CallArg::AbiEncodedDynamicTail {
                        data: permit_tail, ..
                    },
                    CallArg::AbiEncodedDynamicTail {
                        data: details_tail, ..
                    },
                    CallArg::StaticWord { word: owner, .. },
                    CallArg::StaticWord { .. },
                    CallArg::DynamicBytes {
                        data: witness_type, ..
                    },
                    CallArg::DynamicBytes { .. },
                ] = call.args.as_slice()
                {
                    check_packed_batch_args(permit_tail, details_tail, &owner.0, Some(witness_type))
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(is_unsafe) = direct {
            return is_unsafe;
        }
    }

    crate::swap_batch::encode_lowering_call_calldata(call).is_err()
}

/// Zero-allocation check mirroring `unsafe_approval_calldata(call.target, Address::ZERO, &encoded)`
/// for static-argument [`LoweringCall`]s (used by closed-form envelope size estimation).
pub(crate) fn has_unsafe_static_approval_call(call: &LoweringCall, selector: [u8; 4]) -> bool {
    if let Some(index) = transfer_recipient_word(selector)
        && let Some(CallArg::StaticWord { word, .. }) = call.args.get(index)
        && has_public_spender(word.as_slice())
    {
        return true;
    }
    if has_packed_token_recipients(selector) {
        return has_unsafe_packed_token_recipients(call, selector);
    }
    let Some(field) = approval_spender(selector) else {
        return false;
    };
    if call.target == MULTICALL3_ADDRESS {
        return true;
    }
    match field {
        SpenderField::Word(index) => match call.args.get(index) {
            Some(CallArg::StaticWord { word, .. }) => has_public_spender(word.as_slice()),
            None => true,
            Some(_) => crate::swap_batch::encode_lowering_call_calldata(call).is_err(),
        },
        SpenderField::PermitBatch => match call.args.get(1) {
            Some(CallArg::AbiEncodedDynamicTail { data, .. }) => {
                data.get(32..64).is_none_or(has_public_spender)
            }
            None => true,
            Some(_) => crate::swap_batch::encode_lowering_call_calldata(call).is_err(),
        },
    }
}

/// Typed approval calldata must pin the spender even when a policy supplies its own role schema.
pub(crate) fn check_approval_arg(
    index: usize,
    arg_index: usize,
    target: Address,
    selector: [u8; 4],
    arg: &CallArg,
) -> Result<(), LoweringError> {
    if transfer_recipient_word(selector) == Some(arg_index) {
        match arg {
            CallArg::StaticWord {
                word,
                mutability: ArgMutability::Pinned,
                ..
            } if !has_public_spender(word.as_slice()) => {}
            CallArg::AfterReceiptRef { .. } => {}
            _ => return Err(public_multicall3_refusal(index)),
        }
    }
    let Some(field) = approval_spender(selector) else {
        if target == MULTICALL3_ADDRESS && is_signature_transfer(selector) {
            return Err(public_multicall3_refusal(index));
        }
        return Ok(());
    };
    if target == MULTICALL3_ADDRESS {
        return Err(public_multicall3_refusal(index));
    }
    let pinned_spender = match field {
        SpenderField::Word(position) if arg_index == position => match arg {
            CallArg::StaticWord {
                word,
                mutability: ArgMutability::Pinned,
                ..
            } => Some(word.as_slice()),
            _ => None,
        },
        SpenderField::PermitBatch if arg_index == 1 => match arg {
            CallArg::AbiEncodedDynamicTail {
                data,
                mutability: ArgMutability::Pinned,
                ..
            } => data.get(32..64),
            _ => None,
        },
        _ => return Ok(()),
    };
    let Some(word) = pinned_spender else {
        return Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            detail: format!("call #{index} must pin the approval spender"),
        });
    };
    if has_public_spender(word) {
        return Err(public_multicall3_refusal(index));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Bytes, Uint};

    use crate::spec::CallArgRole;

    const OWNER: Address = Address::repeat_byte(0x11);
    const TOKEN: Address = Address::repeat_byte(0x22);
    const PERMIT2: Address = Address::repeat_byte(0x33);
    const PRIVATE_SPENDER: Address = Address::repeat_byte(0x44);

    #[test]
    fn permit_single_and_batch_reject_public_spenders() {
        let details = || PermitDetails {
            token: TOKEN,
            amount: Uint::<160, 3>::from(10u64),
            expiration: Uint::<48, 1>::from(100u64),
            nonce: Uint::<48, 1>::ZERO,
        };
        for (spender, refused) in [(MULTICALL3_ADDRESS, true), (PRIVATE_SPENDER, false)] {
            let single = permit_0Call {
                owner: OWNER,
                permitSingle: PermitSingle {
                    details: details(),
                    spender,
                    sigDeadline: U256::MAX,
                },
                signature: Bytes::new(),
            };
            assert_eq!(
                unsafe_approval_calldata(PERMIT2, OWNER, &single.abi_encode()),
                refused
            );
            assert_eq!(
                check_approval_arg(
                    0,
                    5,
                    PERMIT2,
                    permit_0Call::SELECTOR,
                    &CallArg::pinned_address(spender, CallArgRole::GenericStaticWord),
                )
                .is_err(),
                refused
            );

            let batch = permit_1Call {
                owner: OWNER,
                permitBatch: PermitBatch {
                    details: vec![details()],
                    spender,
                    sigDeadline: U256::MAX,
                },
                signature: Bytes::new(),
            };
            assert_eq!(
                unsafe_approval_calldata(PERMIT2, OWNER, &batch.abi_encode()),
                refused
            );
        }
    }

    #[test]
    fn permit_transfer_from_refuses_public_implicit_spender() {
        let transfer = permitTransferFrom_0Call {
            permit: PermitTransferFrom {
                permitted: TokenPermissions {
                    token: TOKEN,
                    amount: U256::from(10u64),
                },
                nonce: U256::ZERO,
                deadline: U256::MAX,
            },
            transferDetails: SignatureTransferDetails {
                to: OWNER,
                requestedAmount: U256::from(10u64),
            },
            owner: OWNER,
            signature: Bytes::new(),
        }
        .abi_encode();
        assert!(unsafe_approval_calldata(
            PERMIT2,
            MULTICALL3_ADDRESS,
            &transfer
        ));
        assert!(!unsafe_approval_calldata(
            PERMIT2,
            PRIVATE_SPENDER,
            &transfer
        ));
    }

    #[test]
    fn malformed_permit2_and_set_approval_for_all_fail_closed() {
        // Malformed / truncated Permit2 signature transfer MUST fail closed (true).
        let mut truncated = Vec::from(permitTransferFrom_0Call::SELECTOR);
        truncated.extend_from_slice(&[0u8; 16]);
        assert!(unsafe_approval_calldata(
            PERMIT2,
            PRIVATE_SPENDER,
            &truncated
        ));

        // Malformed Permit2 allowance batch transfer MUST fail closed (true).
        let mut bad_batch = Vec::from(IPermit2Move::transferFrom_1Call::SELECTOR);
        bad_batch.extend_from_slice(&[0xffu8; 32]);
        assert!(unsafe_approval_calldata(
            PERMIT2,
            PRIVATE_SPENDER,
            &bad_batch
        ));

        // ERC-721 / ERC-1155 setApprovalForAll(MULTICALL3, true) MUST be refused.
        let mut set_approval = vec![0xa2, 0x2c, 0xb4, 0x65];
        let mut spender_word = [0u8; 32];
        spender_word[12..32].copy_from_slice(MULTICALL3_ADDRESS.as_slice());
        set_approval.extend_from_slice(&spender_word);
        let mut approved_word = [0u8; 32];
        approved_word[31] = 1;
        set_approval.extend_from_slice(&approved_word);
        assert!(unsafe_approval_calldata(TOKEN, OWNER, &set_approval));
    }

    fn make_test_call(target: Address, selector: [u8; 4], args: Vec<CallArg>) -> LoweringCall {
        use crate::spec::{CallFailureMode, CallKind, CallerContextRequirement, ReturnCaptureMode};

        LoweringCall {
            target,
            selector: Some(selector),
            raw_calldata_override: None,
            call_kind: CallKind::Call,
            native_value: U256::ZERO,
            args,
            return_mode: ReturnCaptureMode::Discard,
            caller_context: CallerContextRequirement::ContextAgnostic,
            failure_mode: CallFailureMode::MustSucceed,
        }
    }

    #[test]
    fn direct_packed_token_recipient_check_matches_encode_decode_round_trip() {
        for recipient in [PRIVATE_SPENDER, MULTICALL3_ADDRESS] {
            let encoded_full = IPermit2Move::transferFrom_1Call {
                transfers: vec![Permit2AllowanceTransfer {
                    from: OWNER,
                    to: recipient,
                    amount: Uint::<160, 3>::from(100u64),
                    token: TOKEN,
                }],
            }
            .abi_encode();
            let tail = bytes::Bytes::copy_from_slice(encoded_full.get(36..).unwrap_or(&[]));
            let call = make_test_call(
                PERMIT2,
                IPermit2Move::transferFrom_1Call::SELECTOR,
                vec![CallArg::AbiEncodedDynamicTail {
                    data: tail,
                    role: CallArgRole::GenericStaticWord,
                    mutability: ArgMutability::Pinned,
                }],
            );
            let expected = crate::swap_batch::encode_lowering_call_calldata(&call).is_err();
            assert_eq!(
                has_unsafe_packed_token_recipients(
                    &call,
                    IPermit2Move::transferFrom_1Call::SELECTOR
                ),
                expected,
                "transferFrom(Permit2AllowanceTransfer[]) mismatch for {recipient}"
            );
        }

        for recipient in [PRIVATE_SPENDER, MULTICALL3_ADDRESS] {
            let call = make_test_call(
                PERMIT2,
                permitTransferFrom_0Call::SELECTOR,
                vec![
                    CallArg::pinned_address(TOKEN, CallArgRole::TokenAddress),
                    CallArg::u256(
                        U256::from(10u64),
                        CallArgRole::BoundedAmount,
                        ArgMutability::Pinned,
                    ),
                    CallArg::u256(
                        U256::ZERO,
                        CallArgRole::GenericStaticWord,
                        ArgMutability::Pinned,
                    ),
                    CallArg::u256(
                        U256::from(999u64),
                        CallArgRole::Deadline,
                        ArgMutability::Pinned,
                    ),
                    CallArg::pinned_address(recipient, CallArgRole::Recipient),
                    CallArg::u256(
                        U256::from(10u64),
                        CallArgRole::BoundedAmount,
                        ArgMutability::Pinned,
                    ),
                    CallArg::pinned_address(OWNER, CallArgRole::TargetAddress),
                    CallArg::DynamicBytes {
                        data: bytes::Bytes::from_static(&[0xaa; 65]),
                        role: CallArgRole::RawBytesPayload,
                        mutability: ArgMutability::Pinned,
                    },
                ],
            );
            let expected = crate::swap_batch::encode_lowering_call_calldata(&call).is_err();
            assert_eq!(
                has_unsafe_packed_token_recipients(&call, permitTransferFrom_0Call::SELECTOR),
                expected,
                "permitTransferFrom single mismatch for {recipient}"
            );
        }
    }

    #[test]
    fn direct_permit_witness_recipient_check_validates_utf8_and_recipient() {
        for witness_bytes in [b"Witness(uint256 x)".as_slice(), &[0xffu8, 0xfeu8]] {
            let call = make_test_call(
                PERMIT2,
                permitWitnessTransferFrom_0Call::SELECTOR,
                vec![
                    CallArg::pinned_address(TOKEN, CallArgRole::TokenAddress),
                    CallArg::u256(
                        U256::from(10u64),
                        CallArgRole::BoundedAmount,
                        ArgMutability::Pinned,
                    ),
                    CallArg::u256(
                        U256::ZERO,
                        CallArgRole::GenericStaticWord,
                        ArgMutability::Pinned,
                    ),
                    CallArg::u256(
                        U256::from(999u64),
                        CallArgRole::Deadline,
                        ArgMutability::Pinned,
                    ),
                    CallArg::pinned_address(PRIVATE_SPENDER, CallArgRole::Recipient),
                    CallArg::u256(
                        U256::from(10u64),
                        CallArgRole::BoundedAmount,
                        ArgMutability::Pinned,
                    ),
                    CallArg::pinned_address(OWNER, CallArgRole::TargetAddress),
                    CallArg::u256(
                        U256::from(7u64),
                        CallArgRole::GenericStaticWord,
                        ArgMutability::Pinned,
                    ),
                    CallArg::DynamicBytes {
                        data: bytes::Bytes::copy_from_slice(witness_bytes),
                        role: CallArgRole::RawBytesPayload,
                        mutability: ArgMutability::Pinned,
                    },
                    CallArg::DynamicBytes {
                        data: bytes::Bytes::from_static(&[0xbb; 65]),
                        role: CallArgRole::RawBytesPayload,
                        mutability: ArgMutability::Pinned,
                    },
                ],
            );
            let expected = crate::swap_batch::encode_lowering_call_calldata(&call).is_err();
            assert_eq!(
                has_unsafe_packed_token_recipients(
                    &call,
                    permitWitnessTransferFrom_0Call::SELECTOR
                ),
                expected,
                "permitWitnessTransferFrom single mismatch"
            );
        }
    }
}
