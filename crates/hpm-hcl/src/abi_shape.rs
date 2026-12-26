//! ABI shapes for provider recipes (design §5.1 "ABI shapes").
//!
//! The data type [`AbiShape`] lives in `hpm_execution_ir::model` because `ReadTemplate` carries
//! one; this module builds it from manifest ABI parameters, keeping every component name, and
//! does everything that needs `alloy`:
//!
//! - [`shape_of_param`] and [`shape_of_params`] build shapes; [`AbiFunction`] is one function's
//!   selector, input and output shapes.
//! - [`to_dyn_sol_type`] converts a shape for `alloy-dyn-abi`.
//! - [`decode_outputs`] decodes return data strictly: a non-canonical encoding (dirty high bits,
//!   trailing bytes) is refused, never truncated.
//! - [`project_shape`] types a projection path (`.field`, `[i]`, `.0`) at compile time and
//!   [`project_value`] follows it at run time; an unknown step is `E3100`.
//! - [`encode_value`] and [`encode_call`] encode by component name: a tuple value whose fields
//!   are named must name every component of the tuple and nothing else (`E3101`). This replaces
//!   the positional-only `const_value_to_dyn_sol_value` for recipes; the v1 path keeps it.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::fmt;

use alloy_dyn_abi::{DynSolType, DynSolValue};
use alloy_json_abi::{Function, Param, StateMutability};
use alloy_primitives::{B256, Bytes, I256, U256};
use hpm_domain::DiagCode;
use hpm_execution_ir::model::{AbiScalar, AbiShape, AbiValue};

/// Most bits of an ABI integer.
const MAX_INT_BITS: u16 = 256;
/// Most bytes of a fixed-size ABI byte string.
const MAX_FIXED_BYTES: u8 = 32;
/// Bytes of one ABI word.
const WORD: usize = 32;

/// Why an ABI shape could not be built, decoded, projected or encoded.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed failure classes of the ABI shape layer"
)]
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AbiShapeError {
    /// A manifest ABI parameter has a type a recipe cannot use.
    #[error("unsupported ABI type `{ty}`")]
    UnsupportedType {
        /// The parameter's type text.
        ty: String,
    },
    /// A shape is not a valid Solidity type (for example `uint7` or `bytes33`).
    #[error("invalid ABI shape: {0}")]
    InvalidShape(ShapeDefect),
    /// Return data does not decode canonically as the declared outputs.
    #[error("return data does not decode as `{ty}`")]
    Decode {
        /// The declared output type.
        ty: String,
    },
    /// A projection names a component the shape does not have.
    #[error("unknown projection `{step}` on `{ty}`")]
    UnknownProjection {
        /// The offending step, as written.
        step: String,
        /// The type it was applied to.
        ty: String,
    },
    /// A value does not fit the parameter it is encoded into.
    #[error("argument `{path}`: {problem}")]
    Mismatch {
        /// Where in the arguments, for example `params[0].recipient`.
        path: String,
        /// What is wrong.
        problem: Mismatch,
    },
}

impl AbiShapeError {
    /// Stable diagnostic code.
    ///
    /// An unusable manifest type is `E3001` (invalid ABI payload), undecodable return data is
    /// `E3004` (return type mismatch), an unknown projection is `E3100` and an argument that does
    /// not fit its parameter is `E3101` (design §3.5).
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::UnsupportedType { .. } | Self::InvalidShape(_) => DiagCode::E3001,
            Self::Decode { .. } => DiagCode::E3004,
            Self::UnknownProjection { .. } => DiagCode::E3100,
            Self::Mismatch { .. } => DiagCode::E3101,
        }
    }
}

/// Why an [`AbiShape`] is not a valid Solidity type.
#[expect(clippy::exhaustive_enums, reason = "closed shape defects")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ShapeDefect {
    /// An integer width that is not a multiple of 8 in `8..=256`.
    #[error("integer width {0} is not a multiple of 8 in 8..=256")]
    IntWidth(u16),
    /// A fixed byte width outside `1..=32`.
    #[error("fixed byte width {0} is not in 1..=32")]
    FixedBytesWidth(u8),
    /// A tuple without components (Solidity has no empty struct).
    #[error("a tuple needs at least one component")]
    EmptyTuple,
    /// A fixed-size array of length zero (`T[0]` is invalid in Solidity).
    #[error("fixed-size array length must be at least 1")]
    ZeroLengthArray,
    /// Function parameters and outputs must form a tuple.
    #[error("a parameter or output list must be a tuple")]
    NotASequence,
}

/// How a value fails to fit its parameter.
#[expect(clippy::exhaustive_enums, reason = "closed encoding mismatches")]
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Mismatch {
    /// The value has another kind than the parameter.
    #[error("expected `{expected}`, found {found}")]
    Kind {
        /// The parameter type.
        expected: String,
        /// The value's kind.
        found: &'static str,
    },
    /// An integer or byte string does not fit the parameter's width.
    #[error("value does not fit `{expected}`")]
    OutOfRange {
        /// The parameter type.
        expected: String,
    },
    /// A sequence has the wrong number of elements.
    #[error("expected {expected} elements, found {found}")]
    Length {
        /// Elements the parameter needs.
        expected: usize,
        /// Elements the value has.
        found: usize,
    },
    /// A named tuple value lacks a component.
    #[error("missing field `{0}`")]
    MissingField(String),
    /// A named tuple value has a field the tuple does not.
    #[error("unexpected field `{0}`")]
    ExtraField(String),
    /// A tuple value names some fields and not others, or names one twice.
    #[error("tuple fields must all be named, once each, or match the components by position")]
    MixedFields,
    /// A named tuple value meets a tuple whose components have no names.
    #[error("tuple component #{0} has no name; pass its fields by position")]
    UnnamedComponent(usize),
}

/// One function of a manifest ABI, with the shapes a recipe types and encodes against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbiFunction {
    /// Function name.
    pub name: String,
    /// 4-byte selector.
    pub selector: [u8; 4],
    /// Parameters, as a tuple named by parameter.
    pub inputs: AbiShape,
    /// Outputs, as a tuple named by output.
    pub outputs: AbiShape,
    /// Declared state mutability.
    pub mutability: StateMutability,
}

impl AbiFunction {
    /// Builds the shapes of `function`.
    ///
    /// # Errors
    ///
    /// Returns [`AbiShapeError::UnsupportedType`] for a parameter type a recipe cannot use.
    pub fn from_function(function: &Function) -> Result<Self, AbiShapeError> {
        Ok(Self {
            name: String::from(function.name.as_str()),
            selector: function.selector().0,
            inputs: shape_of_params(&function.inputs)?,
            outputs: shape_of_params(&function.outputs)?,
            mutability: function.state_mutability,
        })
    }

    /// Shape of the value [`decode_outputs`] returns for this function.
    #[must_use]
    pub const fn output_value_shape(&self) -> &AbiShape {
        output_value_shape(&self.outputs)
    }

    /// Number of parameters.
    #[must_use]
    pub const fn arity(&self) -> usize {
        match &self.inputs {
            AbiShape::Tuple(params) => params.len(),
            AbiShape::Scalar(_) | AbiShape::Array(_) | AbiShape::FixedArray(..) => 0,
        }
    }
}

/// Builds the shape of one ABI parameter, keeping tuple component names.
///
/// # Errors
///
/// Returns [`AbiShapeError::UnsupportedType`] for `function`, user-defined types or text that
/// is not a Solidity type.
pub fn shape_of_param(param: &Param) -> Result<AbiShape, AbiShapeError> {
    shape_of_type(&param.ty, &param.components)
}

/// Builds the tuple shape of a parameter list (function inputs, outputs or tuple components),
/// keeping each parameter's name; an unnamed parameter has `None`.
///
/// # Errors
///
/// As [`shape_of_param`].
pub fn shape_of_params(params: &[Param]) -> Result<AbiShape, AbiShapeError> {
    params
        .iter()
        .map(|param| Ok((param_name(param), shape_of_param(param)?)))
        .collect::<Result<Vec<_>, _>>()
        .map(AbiShape::Tuple)
}

fn param_name(param: &Param) -> Option<String> {
    (!param.name.is_empty()).then(|| String::from(param.name.as_str()))
}

fn shape_of_type(ty: &str, components: &[Param]) -> Result<AbiShape, AbiShapeError> {
    let unsupported = || AbiShapeError::UnsupportedType {
        ty: String::from(ty),
    };
    if let Some(head) = ty.strip_suffix(']') {
        let (inner, len) = head.rsplit_once('[').ok_or_else(unsupported)?;
        let element = Box::new(shape_of_type(inner, components)?);
        return if len.is_empty() {
            Ok(AbiShape::Array(element))
        } else {
            let len = canonical_decimal(len).ok_or_else(unsupported)?;
            let len = u16::try_from(len).map_err(|_| unsupported())?;
            if len == 0 {
                return Err(AbiShapeError::InvalidShape(ShapeDefect::ZeroLengthArray));
            }
            Ok(AbiShape::FixedArray(element, len))
        };
    }
    if ty == "tuple" {
        if components.is_empty() {
            return Err(unsupported());
        }
        return shape_of_params(components);
    }
    if let Some(scalar) = parse_canonical_scalar_fast(ty) {
        return Ok(AbiShape::Scalar(scalar));
    }
    let scalar = match DynSolType::parse(ty).map_err(|_| unsupported())? {
        DynSolType::Bool => AbiScalar::Bool,
        DynSolType::Address => AbiScalar::Address,
        DynSolType::Bytes => AbiScalar::Bytes,
        DynSolType::String => AbiScalar::String,
        DynSolType::Uint(bits) => AbiScalar::Uint(u16::try_from(bits).map_err(|_| unsupported())?),
        DynSolType::Int(bits) => AbiScalar::Int(u16::try_from(bits).map_err(|_| unsupported())?),
        DynSolType::FixedBytes(len) => {
            AbiScalar::FixedBytes(u8::try_from(len).map_err(|_| unsupported())?)
        }
        _ => return Err(unsupported()),
    };
    Ok(AbiShape::Scalar(scalar))
}

/// Fast-path matcher for canonical Solidity scalar type names without invoking `DynSolType::parse`.
/// Returns `None` for any non-canonical, compound, or unrecognized type so callers fall back to
/// `DynSolType::parse` with identical semantics and diagnostics.
fn parse_canonical_scalar_fast(ty: &str) -> Option<AbiScalar> {
    match ty {
        "uint256" | "uint" => return Some(AbiScalar::Uint(256)),
        "address" => return Some(AbiScalar::Address),
        "bool" => return Some(AbiScalar::Bool),
        "bytes32" => return Some(AbiScalar::FixedBytes(32)),
        "bytes" => return Some(AbiScalar::Bytes),
        "string" => return Some(AbiScalar::String),
        "int256" | "int" => return Some(AbiScalar::Int(256)),
        _ => {}
    }
    if let Some(bits) = ty.strip_prefix("uint") {
        return parse_canonical_int_bits(bits).map(AbiScalar::Uint);
    }
    if let Some(bits) = ty.strip_prefix("int") {
        return parse_canonical_int_bits(bits).map(AbiScalar::Int);
    }
    if let Some(len) = ty.strip_prefix("bytes") {
        return parse_canonical_fixed_bytes_len(len).map(AbiScalar::FixedBytes);
    }
    None
}

fn parse_canonical_int_bits(bits: &str) -> Option<u16> {
    match bits {
        "8" => Some(8),
        "16" => Some(16),
        "24" => Some(24),
        "32" => Some(32),
        "40" => Some(40),
        "48" => Some(48),
        "56" => Some(56),
        "64" => Some(64),
        "72" => Some(72),
        "80" => Some(80),
        "88" => Some(88),
        "96" => Some(96),
        "104" => Some(104),
        "112" => Some(112),
        "120" => Some(120),
        "128" => Some(128),
        "136" => Some(136),
        "144" => Some(144),
        "152" => Some(152),
        "160" => Some(160),
        "168" => Some(168),
        "176" => Some(176),
        "184" => Some(184),
        "192" => Some(192),
        "200" => Some(200),
        "208" => Some(208),
        "216" => Some(216),
        "224" => Some(224),
        "232" => Some(232),
        "240" => Some(240),
        "248" => Some(248),
        "256" => Some(256),
        _ => None,
    }
}

fn parse_canonical_fixed_bytes_len(len: &str) -> Option<u8> {
    match len {
        "1" => Some(1),
        "2" => Some(2),
        "3" => Some(3),
        "4" => Some(4),
        "5" => Some(5),
        "6" => Some(6),
        "7" => Some(7),
        "8" => Some(8),
        "9" => Some(9),
        "10" => Some(10),
        "11" => Some(11),
        "12" => Some(12),
        "13" => Some(13),
        "14" => Some(14),
        "15" => Some(15),
        "16" => Some(16),
        "17" => Some(17),
        "18" => Some(18),
        "19" => Some(19),
        "20" => Some(20),
        "21" => Some(21),
        "22" => Some(22),
        "23" => Some(23),
        "24" => Some(24),
        "25" => Some(25),
        "26" => Some(26),
        "27" => Some(27),
        "28" => Some(28),
        "29" => Some(29),
        "30" => Some(30),
        "31" => Some(31),
        "32" => Some(32),
        _ => None,
    }
}

/// `text` if it is canonical decimal text: digits only, no sign, no leading zero except `0`
/// itself. Callers parse it into the integer type they need.
pub(crate) fn canonical_digits(text: &str) -> Option<&str> {
    let canonical = !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    canonical.then_some(text)
}

/// Parses canonical decimal text into a `usize`.
fn canonical_decimal(text: &str) -> Option<usize> {
    canonical_digits(text)?.parse().ok()
}

/// Converts a shape into the dynamic Solidity type `alloy-dyn-abi` encodes and decodes with.
///
/// The conversion is structural; [`validate_shape`] says whether the result is a valid
/// Solidity type, and [`decode_outputs`] and [`encode_value`] check it themselves.
#[must_use]
pub fn to_dyn_sol_type(shape: &AbiShape) -> DynSolType {
    match shape {
        AbiShape::Scalar(scalar) => match *scalar {
            AbiScalar::Bool => DynSolType::Bool,
            AbiScalar::Uint(bits) => DynSolType::Uint(usize::from(bits)),
            AbiScalar::Int(bits) => DynSolType::Int(usize::from(bits)),
            AbiScalar::Address => DynSolType::Address,
            AbiScalar::FixedBytes(len) => DynSolType::FixedBytes(usize::from(len)),
            AbiScalar::Bytes => DynSolType::Bytes,
            AbiScalar::String => DynSolType::String,
        },
        AbiShape::Tuple(components) => DynSolType::Tuple(
            components
                .iter()
                .map(|(_, component)| to_dyn_sol_type(component))
                .collect(),
        ),
        AbiShape::Array(element) => DynSolType::Array(Box::new(to_dyn_sol_type(element))),
        AbiShape::FixedArray(element, len) => {
            DynSolType::FixedArray(Box::new(to_dyn_sol_type(element)), usize::from(*len))
        }
    }
}

/// Solidity type name of a shape, for diagnostics.
fn type_name(shape: &AbiShape) -> String {
    to_dyn_sol_type(shape).sol_type_name().into_owned()
}

/// Checks that `shape` is a valid Solidity type: every integer and byte width is valid and no
/// tuple is empty.
///
/// # Errors
///
/// Returns [`AbiShapeError::InvalidShape`] naming the first defect.
pub fn validate_shape(shape: &AbiShape) -> Result<(), AbiShapeError> {
    match shape {
        AbiShape::Scalar(AbiScalar::Uint(bits) | AbiScalar::Int(bits)) => {
            if *bits == 0 || *bits > MAX_INT_BITS || !bits.is_multiple_of(8) {
                return Err(AbiShapeError::InvalidShape(ShapeDefect::IntWidth(*bits)));
            }
            Ok(())
        }
        AbiShape::Scalar(AbiScalar::FixedBytes(len)) => {
            if *len == 0 || *len > MAX_FIXED_BYTES {
                return Err(AbiShapeError::InvalidShape(ShapeDefect::FixedBytesWidth(
                    *len,
                )));
            }
            Ok(())
        }
        AbiShape::Scalar(
            AbiScalar::Bool | AbiScalar::Address | AbiScalar::Bytes | AbiScalar::String,
        ) => Ok(()),
        AbiShape::Tuple(components) if components.is_empty() => {
            Err(AbiShapeError::InvalidShape(ShapeDefect::EmptyTuple))
        }
        AbiShape::Tuple(components) => components
            .iter()
            .try_for_each(|(_, component)| validate_shape(component)),
        AbiShape::FixedArray(_, 0) => {
            Err(AbiShapeError::InvalidShape(ShapeDefect::ZeroLengthArray))
        }
        AbiShape::Array(element) | AbiShape::FixedArray(element, _) => validate_shape(element),
    }
}

/// Checks a parameter or output list: a tuple, possibly empty, of valid shapes.
fn validate_sequence(shape: &AbiShape) -> Result<&[(Option<String>, AbiShape)], AbiShapeError> {
    let AbiShape::Tuple(components) = shape else {
        return Err(AbiShapeError::InvalidShape(ShapeDefect::NotASequence));
    };
    components
        .iter()
        .try_for_each(|(_, component)| validate_shape(component))?;
    Ok(components)
}

/// Shape of the value [`decode_outputs`] returns for the output tuple `outputs`: the only
/// output's own shape when there is exactly one, else `outputs` itself.
///
/// This is the one rule that lets `read.balance > 0` see a `uint256` and `read.reserve.config`
/// project into a single struct output, while a function with several outputs reads as a
/// tuple of them.
#[must_use]
pub const fn output_value_shape(outputs: &AbiShape) -> &AbiShape {
    match outputs {
        AbiShape::Tuple(components) => match components.as_slice() {
            [(_, only)] => only,
            _ => outputs,
        },
        AbiShape::Scalar(_) | AbiShape::Array(_) | AbiShape::FixedArray(..) => outputs,
    }
}

/// Decodes return data against the output tuple `outputs` (a function's whole output
/// sequence, as [`shape_of_params`] builds it).
///
/// The data's layout is checked first in one linear pass (`canonical_length`): every dynamic
/// offset must point exactly where the previous encoding ends. A decoder follows offsets
/// wherever they point, so data whose heads all alias one tail would otherwise be decoded once
/// per head, quadratic in the data's size. The data is then decoded as a sequence with
/// `DynSolType::abi_decode_sequence` and must re-encode to exactly the same bytes, so dirty high
/// bits, a non-boolean `bool` and trailing bytes are refused rather than truncated. The value carries the shape's
/// component names. It has the shape [`output_value_shape`] gives: the only output itself when
/// there is one, else the tuple of all outputs.
///
/// # Errors
///
/// Returns [`AbiShapeError::InvalidShape`] if `outputs` is not a tuple of valid shapes, and
/// [`AbiShapeError::Decode`] if the data does not decode canonically or a value is wider than
/// its type.
pub fn decode_outputs(data: &[u8], outputs: &AbiShape) -> Result<AbiValue, AbiShapeError> {
    let components = validate_sequence(outputs)?;
    let undecodable = || AbiShapeError::Decode {
        ty: type_name(outputs),
    };
    let shapes = || components.iter().map(|(_, component)| component);
    if canonical_length(shapes, data, 0) != Some(data.len()) {
        return Err(undecodable());
    }
    let decoded = to_dyn_sol_type(outputs)
        .abi_decode_sequence(data)
        .map_err(|_| undecodable())?;
    if decoded.abi_encode_sequence().as_deref() != Some(data) {
        return Err(undecodable());
    }
    let AbiValue::Tuple(mut values) = abi_value(decoded, outputs).ok_or_else(undecodable)? else {
        return Err(undecodable());
    };
    if values.len() == 1
        && let Some((_, only)) = values.pop()
    {
        return Ok(only);
    }
    Ok(AbiValue::Tuple(values))
}

/// Length of the canonical encoding of the sequence `items()` yields, starting at `start` in
/// `data` (heads, then tails), or `None` if the data does not lay it out canonically.
///
/// Every dynamic item's head must be the offset at which the previous tail ends, so each byte
/// of `data` belongs to at most one item and the pass is linear in `data.len()`. Element
/// contents are not checked here; the re-encode comparison of [`decode_outputs`] does that.
fn canonical_length<'s, I: Iterator<Item = &'s AbiShape>>(
    items: impl Fn() -> I,
    data: &[u8],
    start: usize,
) -> Option<usize> {
    let heads = items().try_fold(0_usize, |total, item| total.checked_add(head_size(item)?))?;
    let mut tail = heads;
    let mut head = start;
    for item in items() {
        if is_dynamic(item) {
            if word_at(data, head)? != tail {
                return None;
            }
            let at = start.checked_add(tail)?;
            tail = tail.checked_add(tail_length(item, data, at)?)?;
            head = head.checked_add(WORD)?;
        } else {
            head = head.checked_add(static_size(item)?)?;
        }
    }
    (start.checked_add(tail)? <= data.len()).then_some(tail)
}

/// Length of the canonical encoding of the dynamic `shape` at `at` in `data`.
fn tail_length(shape: &AbiShape, data: &[u8], at: usize) -> Option<usize> {
    match shape {
        AbiShape::Scalar(AbiScalar::Bytes | AbiScalar::String) => {
            let padded = word_at(data, at)?.div_ceil(WORD).checked_mul(WORD)?;
            let len = WORD.checked_add(padded)?;
            (at.checked_add(len)? <= data.len()).then_some(len)
        }
        AbiShape::Array(element) => {
            let count = word_at(data, at)?;
            let body = at.checked_add(WORD)?;
            // Each element takes at least its head; an element with no bytes at all cannot
            // be bounded by the data, so such an array is refused unless empty.
            let least = count.checked_mul(head_size(element)?)?;
            if least > data.len().checked_sub(body)? || (least == 0 && count > 0) {
                return None;
            }
            let items = || std::iter::repeat_n(&**element, count);
            WORD.checked_add(canonical_length(items, data, body)?)
        }
        AbiShape::FixedArray(element, len) => canonical_length(
            || std::iter::repeat_n(&**element, usize::from(*len)),
            data,
            at,
        ),
        AbiShape::Tuple(components) => canonical_length(
            || components.iter().map(|(_, component)| component),
            data,
            at,
        ),
        AbiShape::Scalar(_) => static_size(shape),
    }
}

/// Whether `shape` is encoded out of line (behind an offset).
fn is_dynamic(shape: &AbiShape) -> bool {
    match shape {
        AbiShape::Scalar(scalar) => matches!(scalar, AbiScalar::Bytes | AbiScalar::String),
        AbiShape::Array(_) => true,
        AbiShape::FixedArray(element, _) => is_dynamic(element),
        AbiShape::Tuple(components) => components
            .iter()
            .any(|(_, component)| is_dynamic(component)),
    }
}

/// Bytes a static `shape` takes in place; `None` for a dynamic one.
fn static_size(shape: &AbiShape) -> Option<usize> {
    match shape {
        AbiShape::Scalar(AbiScalar::Bytes | AbiScalar::String) | AbiShape::Array(_) => None,
        AbiShape::Scalar(_) => Some(WORD),
        AbiShape::FixedArray(element, len) => static_size(element)?.checked_mul(usize::from(*len)),
        AbiShape::Tuple(components) => components
            .iter()
            .try_fold(0_usize, |total, (_, component)| {
                total.checked_add(static_size(component)?)
            }),
    }
}

/// Bytes `shape` takes in its sequence's head: an offset word when dynamic, else itself.
fn head_size(shape: &AbiShape) -> Option<usize> {
    if is_dynamic(shape) {
        Some(WORD)
    } else {
        static_size(shape)
    }
}

/// The word at `at` in `data` as a `usize`, if it is in range and fits.
fn word_at(data: &[u8], at: usize) -> Option<usize> {
    let word = data.get(at..at.checked_add(WORD)?)?;
    usize::try_from(U256::from_be_slice(word)).ok()
}

/// Pairs a decoded dynamic value with its shape, attaching component names and widths.
///
/// `alloy-dyn-abi` keeps a whole word for every integer and fixed byte string, and re-encodes
/// it unchanged, so a value wider than its declared type is refused here.
fn abi_value(value: DynSolValue, shape: &AbiShape) -> Option<AbiValue> {
    Some(match (shape, value) {
        (AbiShape::Scalar(AbiScalar::Bool), DynSolValue::Bool(flag)) => AbiValue::Bool(flag),
        (AbiShape::Scalar(AbiScalar::Uint(bits)), DynSolValue::Uint(word, _))
            if word.bit_len() <= usize::from(*bits) =>
        {
            AbiValue::Uint(word, *bits)
        }
        (AbiShape::Scalar(AbiScalar::Int(bits)), DynSolValue::Int(word, _))
            if fits_signed(word, *bits) =>
        {
            AbiValue::Int(word, *bits)
        }
        (AbiShape::Scalar(AbiScalar::Address), DynSolValue::Address(address)) => {
            AbiValue::Address(address)
        }
        (AbiShape::Scalar(AbiScalar::FixedBytes(len)), DynSolValue::FixedBytes(word, _))
            if tail_is_zero(&word, *len) =>
        {
            AbiValue::FixedBytes(word, *len)
        }
        (AbiShape::Scalar(AbiScalar::Bytes), DynSolValue::Bytes(raw)) => {
            AbiValue::Bytes(Bytes::from(raw))
        }
        (AbiShape::Scalar(AbiScalar::String), DynSolValue::String(text)) => AbiValue::Text(text),
        (AbiShape::Array(element), DynSolValue::Array(items))
        | (AbiShape::FixedArray(element, _), DynSolValue::FixedArray(items)) => AbiValue::Array(
            items
                .into_iter()
                .map(|item| abi_value(item, element))
                .collect::<Option<_>>()?,
        ),
        (AbiShape::Tuple(components), DynSolValue::Tuple(items))
            if components.len() == items.len() =>
        {
            AbiValue::Tuple(
                components
                    .iter()
                    .zip(items)
                    .map(|((name, component), item)| {
                        Some((
                            name.as_deref().map(String::from),
                            abi_value(item, component)?,
                        ))
                    })
                    .collect::<Option<_>>()?,
            )
        }
        _ => return None,
    })
}

/// One step of a projection path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step<'p> {
    /// `.name`: a tuple component by name.
    Name(&'p str),
    /// `.0`: a tuple component by position.
    Position(usize),
    /// `[i]`: an array element, or a tuple component by position.
    Index(usize),
}

impl fmt::Display for Step<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => write!(f, ".{name}"),
            Self::Position(position) => write!(f, ".{position}"),
            Self::Index(index) => write!(f, "[{index}]"),
        }
    }
}

/// Parses `a.b[0].1`: `.`-separated names or positions, each followed by any `[i]` indexes.
/// The path may start with an index (`[0].amount`).
fn parse_path(path: &str) -> Result<Vec<Step<'_>>, AbiShapeError> {
    let malformed = || AbiShapeError::UnknownProjection {
        step: String::from(path),
        ty: String::from("a projection path"),
    };
    let mut steps = Vec::new();
    for (position, part) in path.split('.').enumerate() {
        let (head, mut rest) = part.split_at(part.find('[').unwrap_or(part.len()));
        if !head.is_empty() {
            steps.push(canonical_decimal(head).map_or_else(
                || {
                    is_identifier(head)
                        .then_some(Step::Name(head))
                        .ok_or_else(malformed)
                },
                |index| Ok(Step::Position(index)),
            )?);
        } else if position > 0 || rest.is_empty() {
            return Err(malformed());
        }
        while let Some(open) = rest.strip_prefix('[') {
            let (index, tail) = open.split_once(']').ok_or_else(malformed)?;
            steps.push(Step::Index(canonical_decimal(index).ok_or_else(malformed)?));
            rest = tail;
        }
        if !rest.is_empty() {
            return Err(malformed());
        }
    }
    Ok(steps)
}

fn is_identifier(text: &str) -> bool {
    let mut bytes = text.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Types the projection `path` (for example `config.data`, `[0]`, `reserves[2].1`) on `shape`.
///
/// A name selects a tuple component by name; a position (`.0`) or an index (`[0]`) selects a
/// tuple component by position; an index selects an array element, and on a fixed array it
/// must be in range.
///
/// # Errors
///
/// Returns [`AbiShapeError::UnknownProjection`] (`E3100`) for a malformed path or a step the
/// shape does not have.
pub fn project_shape<'s>(shape: &'s AbiShape, path: &str) -> Result<&'s AbiShape, AbiShapeError> {
    parse_path(path)?
        .into_iter()
        .try_fold(shape, |current, step| {
            shape_step(current, step).ok_or_else(|| unknown_projection(step, current))
        })
}

fn unknown_projection(step: Step<'_>, shape: &AbiShape) -> AbiShapeError {
    AbiShapeError::UnknownProjection {
        step: step.to_string(),
        ty: type_name(shape),
    }
}

fn shape_step<'s>(shape: &'s AbiShape, step: Step<'_>) -> Option<&'s AbiShape> {
    match (shape, step) {
        (AbiShape::Tuple(components), Step::Name(name)) => components
            .iter()
            .find(|(component, _)| component.as_deref() == Some(name))
            .map(|(_, component)| component),
        (AbiShape::Tuple(components), Step::Position(index) | Step::Index(index)) => {
            components.get(index).map(|(_, component)| component)
        }
        (AbiShape::Array(element), Step::Index(_)) => Some(element),
        (AbiShape::FixedArray(element, len), Step::Index(index)) => {
            (index < usize::from(*len)).then_some(&**element)
        }
        _ => None,
    }
}

/// Follows the projection `path` into a decoded value, with the rules of [`project_shape`];
/// an array index must also be in range.
///
/// # Errors
///
/// Returns [`AbiShapeError::UnknownProjection`] (`E3100`) for a malformed path, a step the
/// value does not have, or an index past the end of an array.
pub fn project_value<'v>(value: &'v AbiValue, path: &str) -> Result<&'v AbiValue, AbiShapeError> {
    parse_path(path)?
        .into_iter()
        .try_fold(value, |current, step| {
            value_step(current, step).ok_or_else(|| AbiShapeError::UnknownProjection {
                step: step.to_string(),
                ty: String::from(value_kind(current)),
            })
        })
}

fn value_step<'v>(value: &'v AbiValue, step: Step<'_>) -> Option<&'v AbiValue> {
    match (value, step) {
        (AbiValue::Tuple(fields), Step::Name(name)) => fields
            .iter()
            .find(|(field, _)| field.as_deref() == Some(name))
            .map(|(_, field)| field),
        (AbiValue::Tuple(fields), Step::Position(index) | Step::Index(index)) => {
            fields.get(index).map(|(_, field)| field)
        }
        (AbiValue::Array(items), Step::Index(index)) => items.get(index),
        _ => None,
    }
}

/// Kind of a value, for diagnostics.
const fn value_kind(value: &AbiValue) -> &'static str {
    match value {
        AbiValue::Bool(_) => "a bool",
        AbiValue::Uint(..) => "an unsigned integer",
        AbiValue::Int(..) => "a signed integer",
        AbiValue::Address(_) => "an address",
        AbiValue::FixedBytes(..) => "a fixed byte string",
        AbiValue::Bytes(_) => "bytes",
        AbiValue::Text(_) => "a string",
        AbiValue::Array(_) => "an array",
        AbiValue::Tuple(_) => "a tuple",
    }
}

/// Encodes `value` as the parameter `shape`.
///
/// Integer and byte widths come from the shape: a value's own width is ignored and the value
/// must fit. A tuple value is matched by position when none of its fields is named or when its
/// field names are exactly the components' names in order (a decoded value); otherwise every
/// field must be named, and fields are matched to components by name, in any order.
///
/// # Errors
///
/// Returns [`AbiShapeError::InvalidShape`] for an invalid shape and [`AbiShapeError::Mismatch`]
/// (`E3101`) when the value does not fit: another kind, out of range, a wrong length, or a named
/// tuple value with a missing, extra or repeated field.
pub fn encode_value(value: &AbiValue, shape: &AbiShape) -> Result<DynSolValue, AbiShapeError> {
    validate_shape(shape)?;
    Encoder::default().value(value, shape)
}

/// Encodes a call: the selector, then `args` encoded as the parameter tuple `inputs` (by
/// position, each argument with [`encode_value`]'s rules).
///
/// # Errors
///
/// As [`encode_value`]; `inputs` must be a tuple (possibly empty), and a wrong argument count
/// is a [`Mismatch::Length`].
pub fn encode_call(
    selector: [u8; 4],
    args: &[AbiValue],
    inputs: &AbiShape,
) -> Result<Bytes, AbiShapeError> {
    let params = validate_sequence(inputs)?;
    let mut encoder = Encoder::default();
    if params.len() != args.len() {
        return Err(encoder.mismatch(Mismatch::Length {
            expected: params.len(),
            found: args.len(),
        }));
    }
    let values = params
        .iter()
        .zip(args)
        .enumerate()
        .map(|(position, ((name, param), arg))| {
            encoder.enter(name.as_deref(), position, |encoder| {
                encoder.value(arg, param)
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut calldata = selector.to_vec();
    calldata.extend(DynSolValue::Tuple(values).abi_encode_params());
    Ok(Bytes::from(calldata))
}

/// Encodes values against shapes, tracking the argument path for diagnostics.
#[derive(Debug, Default)]
struct Encoder {
    path: Vec<PathStep>,
}

/// One step of an argument path in a diagnostic.
#[derive(Debug)]
enum PathStep {
    Field(String),
    Index(usize),
}

impl Encoder {
    fn enter<T>(
        &mut self,
        name: Option<&str>,
        position: usize,
        f: impl FnOnce(&mut Self) -> Result<T, AbiShapeError>,
    ) -> Result<T, AbiShapeError> {
        self.path
            .push(name.map_or(PathStep::Index(position), |name| {
                PathStep::Field(String::from(name))
            }));
        let result = f(self);
        self.path.pop();
        result
    }

    fn rendered_path(&self) -> String {
        let mut out = String::new();
        for step in &self.path {
            match step {
                PathStep::Field(name) if out.is_empty() => out.push_str(name),
                PathStep::Field(name) => {
                    out.push('.');
                    out.push_str(name);
                }
                PathStep::Index(index) => {
                    out.push('[');
                    out.push_str(&index.to_string());
                    out.push(']');
                }
            }
        }
        out
    }

    fn mismatch(&self, problem: Mismatch) -> AbiShapeError {
        AbiShapeError::Mismatch {
            path: self.rendered_path(),
            problem,
        }
    }

    fn kind(&self, value: &AbiValue, shape: &AbiShape) -> AbiShapeError {
        self.mismatch(Mismatch::Kind {
            expected: type_name(shape),
            found: value_kind(value),
        })
    }

    fn out_of_range(&self, shape: &AbiShape) -> AbiShapeError {
        self.mismatch(Mismatch::OutOfRange {
            expected: type_name(shape),
        })
    }

    fn value(&mut self, value: &AbiValue, shape: &AbiShape) -> Result<DynSolValue, AbiShapeError> {
        match shape {
            AbiShape::Scalar(scalar) => self.scalar(value, *scalar, shape),
            AbiShape::Array(element) => {
                let AbiValue::Array(items) = value else {
                    return Err(self.kind(value, shape));
                };
                self.items(items, element).map(DynSolValue::Array)
            }
            AbiShape::FixedArray(element, len) => {
                let AbiValue::Array(items) = value else {
                    return Err(self.kind(value, shape));
                };
                if items.len() != usize::from(*len) {
                    return Err(self.mismatch(Mismatch::Length {
                        expected: usize::from(*len),
                        found: items.len(),
                    }));
                }
                self.items(items, element).map(DynSolValue::FixedArray)
            }
            AbiShape::Tuple(components) => {
                let AbiValue::Tuple(fields) = value else {
                    return Err(self.kind(value, shape));
                };
                self.tuple(fields, components).map(DynSolValue::Tuple)
            }
        }
    }

    fn items(
        &mut self,
        items: &[AbiValue],
        element: &AbiShape,
    ) -> Result<Vec<DynSolValue>, AbiShapeError> {
        items
            .iter()
            .enumerate()
            .map(|(index, item)| self.enter(None, index, |encoder| encoder.value(item, element)))
            .collect()
    }

    fn tuple(
        &mut self,
        fields: &[(Option<String>, AbiValue)],
        components: &[(Option<String>, AbiShape)],
    ) -> Result<Vec<DynSolValue>, AbiShapeError> {
        let positional = fields.iter().all(|(name, _)| name.is_none())
            || fields
                .iter()
                .map(|(name, _)| name)
                .eq(components.iter().map(|(name, _)| name));
        if positional {
            if fields.len() != components.len() {
                return Err(self.mismatch(Mismatch::Length {
                    expected: components.len(),
                    found: fields.len(),
                }));
            }
            return components
                .iter()
                .zip(fields)
                .enumerate()
                .map(|(position, ((name, component), (_, field)))| {
                    self.enter(name.as_deref(), position, |encoder| {
                        encoder.value(field, component)
                    })
                })
                .collect();
        }
        let mut by_name = BTreeMap::new();
        for (name, field) in fields {
            let Some(name) = name.as_deref() else {
                return Err(self.mismatch(Mismatch::MixedFields));
            };
            if by_name.insert(name, field).is_some() {
                return Err(self.mismatch(Mismatch::MixedFields));
            }
        }
        let mut values = Vec::with_capacity(components.len());
        for (position, (name, component)) in components.iter().enumerate() {
            let Some(name) = name.as_deref() else {
                return Err(self.mismatch(Mismatch::UnnamedComponent(position)));
            };
            let field = by_name
                .remove(name)
                .ok_or_else(|| self.mismatch(Mismatch::MissingField(String::from(name))))?;
            values.push(self.enter(Some(name), position, |encoder| {
                encoder.value(field, component)
            })?);
        }
        if let Some(extra) = by_name.into_keys().next() {
            return Err(self.mismatch(Mismatch::ExtraField(String::from(extra))));
        }
        Ok(values)
    }

    fn scalar(
        &self,
        value: &AbiValue,
        scalar: AbiScalar,
        shape: &AbiShape,
    ) -> Result<DynSolValue, AbiShapeError> {
        match (scalar, value) {
            (AbiScalar::Bool, AbiValue::Bool(flag)) => Ok(DynSolValue::Bool(*flag)),
            (AbiScalar::Uint(bits), AbiValue::Uint(word, _)) => {
                if word.bit_len() > usize::from(bits) {
                    return Err(self.out_of_range(shape));
                }
                Ok(DynSolValue::Uint(*word, usize::from(bits)))
            }
            (AbiScalar::Int(bits), AbiValue::Int(word, _)) => {
                if !fits_signed(*word, bits) {
                    return Err(self.out_of_range(shape));
                }
                Ok(DynSolValue::Int(*word, usize::from(bits)))
            }
            (AbiScalar::Address, AbiValue::Address(address)) => Ok(DynSolValue::Address(*address)),
            (AbiScalar::FixedBytes(len), AbiValue::FixedBytes(word, value_len)) => {
                if *value_len != len || !tail_is_zero(word, len) {
                    return Err(self.out_of_range(shape));
                }
                Ok(DynSolValue::FixedBytes(*word, usize::from(len)))
            }
            (AbiScalar::Bytes, AbiValue::Bytes(raw)) => Ok(DynSolValue::Bytes(raw.to_vec())),
            (AbiScalar::String, AbiValue::Text(text)) => {
                Ok(DynSolValue::String(String::from(text.as_str())))
            }
            _ => Err(self.kind(value, shape)),
        }
    }
}

/// Whether `value` is representable as `intN` with `bits = N` (a valid width).
fn fits_signed(value: I256, bits: u16) -> bool {
    if bits >= MAX_INT_BITS {
        return true;
    }
    let Some(half) = usize::from(bits)
        .checked_sub(1)
        .and_then(|shift| U256::from(1u8).checked_shl(shift))
    else {
        return false;
    };
    if value.is_negative() {
        value.unsigned_abs() <= half
    } else {
        value.into_raw() < half
    }
}

/// Whether every byte of `word` after the first `len` is zero.
fn tail_is_zero(word: &B256, len: u8) -> bool {
    word.get(usize::from(len)..)
        .is_some_and(|tail| tail.iter().all(|byte| *byte == 0))
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, address};
    use proptest::collection::vec;
    use proptest::prelude::*;

    use super::*;

    /// A reserve-data-shaped view: one static struct output with named fields.
    const RESERVE_VIEW: &str = r#"{
        "type": "function", "name": "getReserveData", "stateMutability": "view",
        "inputs": [{ "name": "asset", "type": "address" }],
        "outputs": [{ "name": "", "type": "tuple", "components": [
            { "name": "configuration", "type": "tuple", "components": [{ "name": "data", "type": "uint256" }] },
            { "name": "liquidityIndex", "type": "uint128" },
            { "name": "currentLiquidityRate", "type": "uint128" },
            { "name": "id", "type": "uint16" },
            { "name": "receiptTokenAddress", "type": "address" },
            { "name": "debtTokenAddress", "type": "address" }
        ] }]
    }"#;

    /// One dynamic struct output: a sequence decode differs from decoding the struct's fields
    /// as the sequence.
    const DYNAMIC_VIEW: &str = r#"{
        "type": "function", "name": "describe", "stateMutability": "view", "inputs": [],
        "outputs": [{ "name": "info", "type": "tuple", "components": [
            { "name": "owner", "type": "address" },
            { "name": "data", "type": "bytes" },
            { "name": "ids", "type": "uint256[]" }
        ] }]
    }"#;

    /// Several outputs, nested arrays and an unnamed output.
    const MULTI_VIEW: &str = r#"{
        "type": "function", "name": "accountData", "stateMutability": "view",
        "inputs": [{ "name": "user", "type": "address" }],
        "outputs": [
            { "name": "totalCollateral", "type": "uint256" },
            { "name": "grid", "type": "uint256[][]" },
            { "name": "", "type": "address[2]" },
            { "name": "legs", "type": "tuple[]", "components": [
                { "name": "pool", "type": "address" }, { "name": "tick", "type": "int24" }
            ] }
        ]
    }"#;

    /// A call taking a tuple array: the named-tuple encoding target.
    const ALLOCATE: &str = r#"{
        "type": "function", "name": "allocate", "stateMutability": "nonpayable",
        "inputs": [
            { "name": "id", "type": "uint256" },
            { "name": "params", "type": "tuple[]", "components": [
                { "name": "chainId", "type": "uint256" },
                { "name": "recipient", "type": "address" },
                { "name": "data", "type": "bytes" }
            ] },
            { "name": "small", "type": "uint8" }
        ],
        "outputs": []
    }"#;

    const HOLDER: Address = address!("0x1111111111111111111111111111111111111111");
    const TOKEN: Address = address!("0x2222222222222222222222222222222222222222");

    fn function(json: &str) -> AbiFunction {
        let function: Function = serde_json::from_str(json).expect("ABI fragment parses");
        AbiFunction::from_function(&function).expect("shapes build")
    }

    fn uint(value: u64, bits: u16) -> AbiValue {
        AbiValue::Uint(U256::from(value), bits)
    }

    fn named(fields: Vec<(&str, AbiValue)>) -> AbiValue {
        AbiValue::Tuple(
            fields
                .into_iter()
                .map(|(name, value)| (Some(String::from(name)), value))
                .collect(),
        )
    }

    fn reserve_value() -> AbiValue {
        named(vec![
            ("configuration", named(vec![("data", uint(7, 256))])),
            ("liquidityIndex", uint(1_000, 128)),
            ("currentLiquidityRate", uint(5, 128)),
            ("id", uint(3, 16)),
            ("receiptTokenAddress", AbiValue::Address(TOKEN)),
            ("debtTokenAddress", AbiValue::Address(Address::ZERO)),
        ])
    }

    fn components(shape: &AbiShape) -> &[(Option<String>, AbiShape)] {
        match shape {
            AbiShape::Tuple(components) => components,
            AbiShape::Scalar(_) | AbiShape::Array(_) | AbiShape::FixedArray(..) => &[],
        }
    }

    fn encode_outputs(value: &AbiValue, outputs: &AbiShape) -> Vec<u8> {
        let sequence = if components(outputs).len() == 1 {
            AbiValue::Tuple(vec![(None, value.clone())])
        } else {
            value.clone()
        };
        encode_value(&sequence, outputs)
            .expect("encodes")
            .abi_encode_sequence()
            .expect("a tuple is a sequence")
    }

    #[test]
    fn abi_shape_keeps_component_names_of_a_struct_output() {
        let reserve = function(RESERVE_VIEW);
        let shape = reserve.output_value_shape();
        let names: Vec<_> = components(shape)
            .iter()
            .map(|(name, _)| name.as_deref())
            .collect();
        assert_eq!(
            names,
            [
                Some("configuration"),
                Some("liquidityIndex"),
                Some("currentLiquidityRate"),
                Some("id"),
                Some("receiptTokenAddress"),
                Some("debtTokenAddress"),
            ]
        );
        assert_eq!(
            to_dyn_sol_type(shape).sol_type_name(),
            "((uint256,),uint128,uint128,uint16,address,address)"
        );
        assert_eq!(reserve.arity(), 1);
        assert_eq!(reserve.selector, [0x35, 0xea, 0x6a, 0x75]);
    }

    #[test]
    fn abi_shape_decodes_a_reserve_shaped_tuple_by_name() {
        let reserve = function(RESERVE_VIEW);
        let data = encode_outputs(&reserve_value(), &reserve.outputs);
        let decoded = decode_outputs(&data, &reserve.outputs).expect("decodes");
        assert_eq!(decoded, reserve_value());
        assert_eq!(
            project_value(&decoded, "receiptTokenAddress"),
            Ok(&AbiValue::Address(TOKEN))
        );
        assert_eq!(
            project_value(&decoded, "configuration.data"),
            Ok(&uint(7, 256))
        );
        assert_eq!(project_value(&decoded, "3"), Ok(&uint(3, 16)));
        assert_eq!(project_value(&decoded, "[3]"), Ok(&uint(3, 16)));
    }

    #[test]
    fn abi_shape_decodes_a_single_dynamic_struct_as_a_sequence() {
        let describe = function(DYNAMIC_VIEW);
        let value = named(vec![
            ("owner", AbiValue::Address(HOLDER)),
            ("data", AbiValue::Bytes(Bytes::from_static(b"\x01\x02\x03"))),
            (
                "ids",
                AbiValue::Array(vec![uint(1, 256), uint(2, 256), uint(3, 256)]),
            ),
        ]);
        let data = encode_outputs(&value, &describe.outputs);
        assert_eq!(decode_outputs(&data, &describe.outputs), Ok(value));
        // Decoding the struct's own fields as the sequence reads the head offset as the owner.
        let struct_as_sequence = describe.output_value_shape();
        assert!(decode_outputs(&data, struct_as_sequence).is_err());
    }

    #[test]
    fn abi_shape_decodes_several_outputs_with_nested_arrays() {
        let multi = function(MULTI_VIEW);
        let value = AbiValue::Tuple(vec![
            (Some(String::from("totalCollateral")), uint(9, 256)),
            (
                Some(String::from("grid")),
                AbiValue::Array(vec![
                    AbiValue::Array(vec![uint(1, 256)]),
                    AbiValue::Array(vec![]),
                    AbiValue::Array(vec![uint(2, 256), uint(3, 256)]),
                ]),
            ),
            (
                None,
                AbiValue::Array(vec![AbiValue::Address(HOLDER), AbiValue::Address(TOKEN)]),
            ),
            (
                Some(String::from("legs")),
                AbiValue::Array(vec![named(vec![
                    ("pool", AbiValue::Address(TOKEN)),
                    (
                        "tick",
                        AbiValue::Int(I256::try_from(-60).expect("fits"), 24),
                    ),
                ])]),
            ),
        ]);
        let data = encode_outputs(&value, &multi.outputs);
        let decoded = decode_outputs(&data, &multi.outputs).expect("decodes");
        assert_eq!(decoded, value);
        assert_eq!(project_value(&decoded, "grid[2][1]"), Ok(&uint(3, 256)));
        assert_eq!(
            project_value(&decoded, "2[1]"),
            Ok(&AbiValue::Address(TOKEN))
        );
        assert_eq!(
            project_value(&decoded, "legs[0].tick"),
            Ok(&AbiValue::Int(I256::try_from(-60).expect("fits"), 24))
        );
        assert_eq!(
            project_value(&decoded, "grid[1][0]").map_err(|err| err.diag_code()),
            Err(DiagCode::E3100)
        );
    }

    #[test]
    fn abi_shape_refuses_non_canonical_return_data() {
        let outputs = AbiShape::Tuple(vec![
            (
                Some(String::from("small")),
                AbiShape::Scalar(AbiScalar::Uint(8)),
            ),
            (
                Some(String::from("flag")),
                AbiShape::Scalar(AbiScalar::Bool),
            ),
            (
                Some(String::from("who")),
                AbiShape::Scalar(AbiScalar::Address),
            ),
        ]);
        let small = B256::with_last_byte(7);
        let flag = B256::with_last_byte(1);
        let who = HOLDER.into_word();
        let dirty = |word: B256, first: u8| {
            let mut raw = word.0;
            if let Some(byte) = raw.first_mut() {
                *byte = first;
            }
            B256::from(raw)
        };
        let data = |words: [B256; 3]| words.iter().flat_map(|word| word.0).collect::<Vec<u8>>();
        let canonical = data([small, flag, who]);
        assert!(decode_outputs(&canonical, &outputs).is_ok());
        let mut trailing = canonical.clone();
        trailing.push(0);
        for data in [
            data([dirty(small, 1), flag, who]),
            data([small, B256::with_last_byte(2), who]),
            data([small, flag, dirty(who, 1)]),
            trailing,
            canonical.get(..64).map_or_else(Vec::new, <[u8]>::to_vec),
        ] {
            assert_eq!(
                decode_outputs(&data, &outputs).map_err(|err| err.diag_code()),
                Err(DiagCode::E3004)
            );
        }
    }

    /// A big-endian ABI word holding `value`.
    fn word(value: usize) -> [u8; 32] {
        U256::from(value).to_be_bytes()
    }

    #[test]
    fn abi_shape_refuses_aliased_backward_and_gapped_offsets() {
        // `uint256[][]` with `n` inner arrays of `m` elements.
        let outputs = AbiShape::Tuple(vec![(
            None,
            AbiShape::Array(Box::new(AbiShape::Array(Box::new(AbiShape::Scalar(
                AbiScalar::Uint(256),
            ))))),
        )]);
        let encode = |heads: &[usize], inner: &[&[usize]]| {
            let mut data = Vec::new();
            data.extend(word(32));
            data.extend(word(heads.len()));
            for head in heads {
                data.extend(word(*head));
            }
            for items in inner {
                data.extend(word(items.len()));
                for item in *items {
                    data.extend(word(*item));
                }
            }
            data
        };
        // Canonical: two inner arrays [1, 2] and [3], the second right after the first.
        let canonical = encode(&[64, 160], &[&[1, 2], &[3]]);
        assert_eq!(
            decode_outputs(&canonical, &outputs),
            Ok(AbiValue::Array(vec![
                AbiValue::Array(vec![uint(1, 256), uint(2, 256)]),
                AbiValue::Array(vec![uint(3, 256)]),
            ]))
        );
        // Every head aliasing one inner array: a decoder would expand it once per head
        // (64 heads of one 64-element array decode to 4,096 words from 4 KiB of data).
        let shared: Vec<usize> = (0..64).collect();
        let aliased = encode(&[64 * 32; 64], &[&shared]);
        // The second head pointing back at the first array, and pointing past a gap.
        let backward = encode(&[64, 64], &[&[1, 2]]);
        let mut gapped = encode(&[64, 192], &[&[1, 2]]);
        gapped.extend(word(0));
        gapped.extend(word(1));
        gapped.extend(word(3));
        // The layout pass itself refuses them, before the decoder could follow the offsets
        // (the re-encode comparison alone would refuse them too, but only after decoding).
        let layout = |data: &[u8]| {
            canonical_length(
                || components(&outputs).iter().map(|(_, shape)| shape),
                data,
                0,
            )
        };
        assert_eq!(layout(&canonical), Some(canonical.len()));
        for data in [aliased, backward, gapped] {
            assert_eq!(layout(&data), None);
            assert_eq!(
                decode_outputs(&data, &outputs).map_err(|err| err.diag_code()),
                Err(DiagCode::E3004)
            );
        }
        // A length no data could hold is refused before anything is allocated.
        let mut huge = encode(&[], &[]);
        if let Some(count) = huge.get_mut(32..64) {
            count.copy_from_slice(&U256::MAX.to_be_bytes::<32>());
        }
        assert_eq!(
            decode_outputs(&huge, &outputs).map_err(|err| err.diag_code()),
            Err(DiagCode::E3004)
        );
    }

    #[test]
    fn abi_shape_types_projections_at_compile_time() {
        let reserve = function(RESERVE_VIEW);
        let shape = reserve.output_value_shape();
        assert_eq!(
            project_shape(shape, "receiptTokenAddress"),
            Ok(&AbiShape::Scalar(AbiScalar::Address))
        );
        assert_eq!(
            project_shape(shape, "configuration.data"),
            Ok(&AbiShape::Scalar(AbiScalar::Uint(256)))
        );
        assert_eq!(
            project_shape(shape, "configuration.0"),
            Ok(&AbiShape::Scalar(AbiScalar::Uint(256)))
        );
        let multi = function(MULTI_VIEW);
        assert_eq!(
            project_shape(multi.output_value_shape(), "2[1]"),
            Ok(&AbiShape::Scalar(AbiScalar::Address))
        );
        assert_eq!(
            project_shape(multi.output_value_shape(), "legs[9].pool"),
            Ok(&AbiShape::Scalar(AbiScalar::Address))
        );
        for path in [
            "missingField",
            "configuration.nope",
            "id.more",
            "6",
            "2[2]",
            "legs.pool",
            "configuration..data",
            "configuration[x]",
            "01",
            "",
            "a b",
        ] {
            let shape = if path.starts_with('2') || path.starts_with("legs") {
                multi.output_value_shape()
            } else {
                shape
            };
            assert_eq!(
                project_shape(shape, path).map_err(|err| err.diag_code()),
                Err(DiagCode::E3100),
                "{path}"
            );
        }
    }

    #[test]
    fn abi_shape_encodes_named_tuples_by_component_name() {
        let allocate = function(ALLOCATE);
        let in_order = named(vec![
            ("chainId", uint(8453, 256)),
            ("recipient", AbiValue::Address(HOLDER)),
            ("data", AbiValue::Bytes(Bytes::new())),
        ]);
        let shuffled = named(vec![
            ("data", AbiValue::Bytes(Bytes::new())),
            ("chainId", uint(8453, 256)),
            ("recipient", AbiValue::Address(HOLDER)),
        ]);
        let positional = AbiValue::Tuple(vec![
            (None, uint(8453, 256)),
            (None, AbiValue::Address(HOLDER)),
            (None, AbiValue::Bytes(Bytes::new())),
        ]);
        let call = |param: AbiValue| {
            encode_call(
                allocate.selector,
                &[uint(5, 256), AbiValue::Array(vec![param]), uint(1, 256)],
                &allocate.inputs,
            )
        };
        let expected = call(in_order).expect("encodes");
        assert_eq!(call(shuffled), Ok(expected.clone()));
        assert_eq!(call(positional), Ok(expected.clone()));
        assert_eq!(expected.get(..4), Some(allocate.selector.as_slice()));
    }

    #[test]
    fn abi_shape_named_tuple_encoding_refuses_missing_or_extra_fields() {
        let allocate = function(ALLOCATE);
        let call = |param: AbiValue, small: AbiValue| {
            encode_call(
                allocate.selector,
                &[uint(5, 256), AbiValue::Array(vec![param]), small],
                &allocate.inputs,
            )
        };
        let missing = named(vec![
            ("chainId", uint(8453, 256)),
            ("recipient", AbiValue::Address(HOLDER)),
        ]);
        let extra = named(vec![
            ("chainId", uint(8453, 256)),
            ("recipient", AbiValue::Address(HOLDER)),
            ("data", AbiValue::Bytes(Bytes::new())),
            ("gasLimit", uint(0, 256)),
        ]);
        let mixed = AbiValue::Tuple(vec![
            (Some(String::from("chainId")), uint(8453, 256)),
            (None, AbiValue::Address(HOLDER)),
            (Some(String::from("data")), AbiValue::Bytes(Bytes::new())),
        ]);
        let wrong_kind = named(vec![
            ("chainId", uint(8453, 256)),
            ("recipient", uint(1, 256)),
            ("data", AbiValue::Bytes(Bytes::new())),
        ]);
        assert_eq!(
            call(missing, uint(1, 256)),
            Err(AbiShapeError::Mismatch {
                path: String::from("params[0]"),
                problem: Mismatch::MissingField(String::from("data")),
            })
        );
        assert_eq!(
            call(extra, uint(1, 256)),
            Err(AbiShapeError::Mismatch {
                path: String::from("params[0]"),
                problem: Mismatch::ExtraField(String::from("gasLimit")),
            })
        );
        let valid = named(vec![
            ("chainId", uint(8453, 256)),
            ("recipient", AbiValue::Address(HOLDER)),
            ("data", AbiValue::Bytes(Bytes::new())),
        ]);
        for (param, small, path) in [
            (mixed, uint(1, 256), "params[0]"),
            (wrong_kind, uint(1, 256), "params[0].recipient"),
            (valid, uint(256, 256), "small"),
        ] {
            let err = call(param, small).expect_err("refused");
            assert_eq!(err.diag_code(), DiagCode::E3101);
            assert!(
                matches!(&err, AbiShapeError::Mismatch { path: found, .. } if found == path),
                "{err}"
            );
        }
        assert_eq!(
            encode_call(allocate.selector, &[uint(5, 256)], &allocate.inputs)
                .map_err(|err| err.diag_code()),
            Err(DiagCode::E3101)
        );
    }

    #[test]
    fn abi_shape_checks_widths() {
        for shape in [
            AbiShape::Scalar(AbiScalar::Uint(7)),
            AbiShape::Scalar(AbiScalar::Int(264)),
            AbiShape::Scalar(AbiScalar::Uint(0)),
            AbiShape::Scalar(AbiScalar::FixedBytes(33)),
            AbiShape::Array(Box::new(AbiShape::Scalar(AbiScalar::FixedBytes(0)))),
        ] {
            assert_eq!(
                validate_shape(&shape).map_err(|err| err.diag_code()),
                Err(DiagCode::E3001)
            );
        }
        let int8 = AbiShape::Scalar(AbiScalar::Int(8));
        for (value, fits) in [(-128, true), (127, true), (-129, false), (128, false)] {
            let encoded = encode_value(
                &AbiValue::Int(I256::try_from(value).expect("fits"), 256),
                &int8,
            );
            assert_eq!(encoded.is_ok(), fits, "{value}");
        }
        let bytes4 = AbiShape::Scalar(AbiScalar::FixedBytes(4));
        let word = B256::right_padding_from(&[0xab]);
        assert!(encode_value(&AbiValue::FixedBytes(word, 4), &bytes4).is_ok());
        let long = B256::right_padding_from(&[0xab, 0, 0, 0, 1]);
        assert!(encode_value(&AbiValue::FixedBytes(long, 4), &bytes4).is_err());
        assert!(encode_value(&AbiValue::FixedBytes(word, 3), &bytes4).is_err());
        assert_eq!(
            decode_outputs(&[], &AbiShape::Scalar(AbiScalar::Bool)),
            Err(AbiShapeError::InvalidShape(ShapeDefect::NotASequence))
        );
        assert_eq!(
            decode_outputs(&[], &AbiShape::Tuple(Vec::new())),
            Ok(AbiValue::Tuple(Vec::new()))
        );
        assert_eq!(
            validate_shape(&AbiShape::Tuple(Vec::new())),
            Err(AbiShapeError::InvalidShape(ShapeDefect::EmptyTuple))
        );
    }

    #[test]
    fn abi_shape_refuses_unsupported_parameter_types() {
        for ty in [
            "function",
            "uint7",
            "tuple[01]",
            "uint256[",
            "tuple",
            "bytes33",
        ] {
            let param = Param {
                ty: String::from(ty),
                name: String::from("x"),
                components: Vec::new(),
                internal_type: None,
            };
            assert_eq!(
                shape_of_param(&param).map_err(|err| err.diag_code()),
                Err(DiagCode::E3001),
                "{ty}"
            );
        }
    }

    fn reference_scalar_via_dyn_sol(ty: &str) -> Result<AbiScalar, AbiShapeError> {
        let unsupported = || AbiShapeError::UnsupportedType {
            ty: String::from(ty),
        };
        match DynSolType::parse(ty).map_err(|_| unsupported())? {
            DynSolType::Bool => Ok(AbiScalar::Bool),
            DynSolType::Address => Ok(AbiScalar::Address),
            DynSolType::Bytes => Ok(AbiScalar::Bytes),
            DynSolType::String => Ok(AbiScalar::String),
            DynSolType::Uint(bits) => Ok(AbiScalar::Uint(
                u16::try_from(bits).map_err(|_| unsupported())?,
            )),
            DynSolType::Int(bits) => Ok(AbiScalar::Int(
                u16::try_from(bits).map_err(|_| unsupported())?,
            )),
            DynSolType::FixedBytes(len) => Ok(AbiScalar::FixedBytes(
                u8::try_from(len).map_err(|_| unsupported())?,
            )),
            _ => Err(unsupported()),
        }
    }

    fn reference_shape_of_type(ty: &str, components: &[Param]) -> Result<AbiShape, AbiShapeError> {
        let unsupported = || AbiShapeError::UnsupportedType {
            ty: String::from(ty),
        };
        if let Some(head) = ty.strip_suffix(']') {
            let (inner, len) = head.rsplit_once('[').ok_or_else(unsupported)?;
            let element = Box::new(reference_shape_of_type(inner, components)?);
            return if len.is_empty() {
                Ok(AbiShape::Array(element))
            } else {
                let len = canonical_decimal(len).ok_or_else(unsupported)?;
                let len = u16::try_from(len).map_err(|_| unsupported())?;
                if len == 0 {
                    return Err(AbiShapeError::InvalidShape(ShapeDefect::ZeroLengthArray));
                }
                Ok(AbiShape::FixedArray(element, len))
            };
        }
        if ty == "tuple" {
            if components.is_empty() {
                return Err(unsupported());
            }
            return components
                .iter()
                .map(|p| {
                    Ok((
                        param_name(p),
                        reference_shape_of_type(&p.ty, &p.components)?,
                    ))
                })
                .collect::<Result<Vec<_>, _>>()
                .map(AbiShape::Tuple);
        }
        Ok(AbiShape::Scalar(reference_scalar_via_dyn_sol(ty)?))
    }

    #[test]
    fn fast_scalar_parse_matches_dyn_sol_parse_exhaustively() {
        let mut canonical_cases = vec![
            String::from("address"),
            String::from("bool"),
            String::from("string"),
            String::from("bytes"),
            String::from("uint"),
            String::from("int"),
        ];
        for bits in (8u16..=256).step_by(8) {
            canonical_cases.push(format!("uint{bits}"));
            canonical_cases.push(format!("int{bits}"));
        }
        for len in 1u8..=32 {
            canonical_cases.push(format!("bytes{len}"));
        }

        for ty in &canonical_cases {
            let fast = parse_canonical_scalar_fast(ty);
            let expected = reference_scalar_via_dyn_sol(ty).expect("canonical scalar parses");
            assert_eq!(fast, Some(expected), "fast path mismatch on `{ty}`");
            let param = Param {
                ty: ty.clone(),
                name: String::new(),
                components: Vec::new(),
                internal_type: None,
            };
            assert_eq!(
                shape_of_param(&param),
                Ok(AbiShape::Scalar(expected)),
                "shape_of_param mismatch on `{ty}`"
            );
        }

        let mut fallback_cases = vec![
            String::new(),
            String::from("uint0"),
            String::from("uint7"),
            String::from("uint9"),
            String::from("uint257"),
            String::from("uint08"),
            String::from("uint008"),
            String::from("uint+8"),
            String::from("uint-8"),
            String::from("int0"),
            String::from("int7"),
            String::from("int257"),
            String::from("int08"),
            String::from("bytes0"),
            String::from("bytes33"),
            String::from("bytes01"),
            String::from("bytes001"),
            String::from(" uint256"),
            String::from("uint256 "),
            String::from("function"),
            String::from("fixed8x1"),
            String::from("ufixed128x18"),
            String::from("tuple"),
            String::from("uint256[]"),
            String::from("uint256[4]"),
            String::from("address[2][3]"),
            String::from("bytes32[0]"),
            String::from("unknownType"),
        ];
        for bits in 1u16..=260 {
            if !bits.is_multiple_of(8) {
                fallback_cases.push(format!("uint{bits}"));
                fallback_cases.push(format!("int{bits}"));
            }
        }

        for ty in &fallback_cases {
            assert_eq!(
                parse_canonical_scalar_fast(ty),
                None,
                "non-canonical or compound `{ty}` must fall back"
            );
            let param = Param {
                ty: ty.clone(),
                name: String::new(),
                components: Vec::new(),
                internal_type: None,
            };
            assert_eq!(
                shape_of_param(&param),
                reference_shape_of_type(&param.ty, &param.components),
                "shape_of_param parity mismatch on fallback `{ty}`"
            );
        }
    }

    #[test]
    fn fast_scalar_parse_matches_dyn_sol_parse_across_all_workspace_abis() -> Result<(), String> {
        use std::path::{Path, PathBuf};

        use alloy_json_abi::JsonAbi;

        fn collect_json(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
            let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
                .map_err(|e| format!("read_dir {}: {e}", dir.display()))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("dir entry: {e}"))?
                .into_iter()
                .map(|e| e.path())
                .collect();
            entries.sort();
            for path in entries {
                if path.is_dir() {
                    collect_json(&path, out)?;
                } else if path.extension().and_then(|e| e.to_str()) == Some("json") {
                    out.push(path);
                }
            }
            Ok(())
        }

        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| String::from("locate workspace root"))?;
        let mut files = Vec::new();
        collect_json(&root.join("contracts/abis"), &mut files)?;
        if files.len() < 112 {
            return Err(format!(
                "expected at least 112 workspace ABIs, found {}",
                files.len()
            ));
        }

        let mut fast_hasher = blake3::Hasher::new();
        let mut ref_hasher = blake3::Hasher::new();
        let mut checked_params = 0usize;

        for file in &files {
            let raw = std::fs::read(file).map_err(|e| format!("read {}: {e}", file.display()))?;
            let Ok(abi) = serde_json::from_slice::<JsonAbi>(&raw) else {
                continue;
            };
            for func in abi.functions() {
                for param in func.inputs.iter().chain(func.outputs.iter()) {
                    let fast_res = shape_of_param(param);
                    let ref_res = reference_shape_of_type(&param.ty, &param.components);
                    if fast_res != ref_res {
                        return Err(format!(
                            "ABI shape parity mismatch in {}::{}: fast={fast_res:?}, ref={ref_res:?}",
                            file.display(),
                            func.name
                        ));
                    }
                    let fast_dbg = format!("{fast_res:?}");
                    let ref_dbg = format!("{ref_res:?}");
                    fast_hasher.update(fast_dbg.as_bytes());
                    ref_hasher.update(ref_dbg.as_bytes());
                    checked_params = checked_params.saturating_add(1);
                }
            }
        }
        if checked_params == 0 {
            return Err(String::from(
                "expected workspace ABIs to contain parameters",
            ));
        }
        if fast_hasher.finalize() != ref_hasher.finalize() {
            return Err(String::from("workspace ABI BLAKE3 parity mismatch"));
        }
        Ok(())
    }

    #[test]
    fn abi_shape_resolved_call_keeps_output_params() {
        use std::sync::Arc;

        use alloy_json_abi::JsonAbi;
        use hpm_domain::{Chain, DiagnosticEnvelope, FileId, SourceSpan};
        use hpm_registry::ProxyVerificationMode;

        use crate::contracts::{CallContext, CompiledContract, ContractSource, resolve_abi_call};
        use crate::eval::{ConstValue, TypedValue};

        let abi: JsonAbi = serde_json::from_str(&format!("[{RESERVE_VIEW}]")).expect("ABI parses");
        let contract = CompiledContract {
            alias: String::from("pool"),
            chain: Chain::Base,
            address: TOKEN,
            source: ContractSource::JsonAbi {
                abi_sha256: B256::ZERO,
                expected_codehash: None,
                proxy_mode: ProxyVerificationMode::None,
            },
            abi: Arc::new(abi),
            proxy_mode: ProxyVerificationMode::None,
            implementation_address: None,
            beacon_address: None,
            beacon_codehash: None,
            first_block: None,
            commitment_digest: B256::ZERO,
            span: SourceSpan::new(FileId(0), 0, 0),
        };
        let span = SourceSpan::new(FileId(0), 0, 0);
        let arg = TypedValue::constant(
            ConstValue::Address(HOLDER),
            hpm_execution_ir::IrType::Address,
            span,
        );
        let mut diagnostics = DiagnosticEnvelope::new();
        let resolved = resolve_abi_call(
            &contract,
            "getReserveData",
            &[arg],
            CallContext::ReadOnly,
            span,
            &mut diagnostics,
        )
        .expect("resolves");
        assert_eq!(resolved.output_params.len(), 1);
        let outputs = shape_of_params(&resolved.output_params).expect("shapes build");
        assert_eq!(outputs, function(RESERVE_VIEW).outputs);
        assert_eq!(
            project_shape(output_value_shape(&outputs), "receiptTokenAddress"),
            Ok(&AbiShape::Scalar(AbiScalar::Address))
        );
    }

    /// A scalar shape with a value of that shape.
    fn scalar_case() -> impl Strategy<Value = (AbiShape, AbiValue)> {
        prop_oneof![
            any::<bool>()
                .prop_map(|flag| (AbiShape::Scalar(AbiScalar::Bool), AbiValue::Bool(flag))),
            any::<u8>().prop_map(|value| {
                (
                    AbiShape::Scalar(AbiScalar::Uint(8)),
                    AbiValue::Uint(U256::from(value), 8),
                )
            }),
            any::<u128>().prop_map(|value| {
                (
                    AbiShape::Scalar(AbiScalar::Uint(128)),
                    AbiValue::Uint(U256::from(value), 128),
                )
            }),
            any::<[u64; 4]>().prop_map(|limbs| {
                (
                    AbiShape::Scalar(AbiScalar::Uint(256)),
                    AbiValue::Uint(U256::from_limbs(limbs), 256),
                )
            }),
            any::<i64>().prop_map(|value| {
                (
                    AbiShape::Scalar(AbiScalar::Int(64)),
                    AbiValue::Int(I256::try_from(value).expect("fits"), 64),
                )
            }),
            any::<[u8; 20]>().prop_map(|raw| {
                (
                    AbiShape::Scalar(AbiScalar::Address),
                    AbiValue::Address(Address::from(raw)),
                )
            }),
            vec(any::<u8>(), 0..40).prop_map(|raw| {
                (
                    AbiShape::Scalar(AbiScalar::Bytes),
                    AbiValue::Bytes(Bytes::from(raw)),
                )
            }),
            "[a-z]{0,12}"
                .prop_map(|text| { (AbiShape::Scalar(AbiScalar::String), AbiValue::Text(text)) }),
        ]
    }

    /// A shape with a value of that shape, nesting tuples and arrays.
    fn case() -> impl Strategy<Value = (AbiShape, AbiValue)> {
        scalar_case().prop_recursive(3, 24, 4, |inner| {
            prop_oneof![
                vec(inner.clone(), 1..4).prop_map(|cases| {
                    let (shapes, values): (Vec<_>, Vec<_>) = cases
                        .into_iter()
                        .enumerate()
                        .map(|(index, (shape, value))| {
                            let name = format!("f{index}");
                            ((Some(name.clone()), shape), (Some(name), value))
                        })
                        .unzip();
                    (AbiShape::Tuple(shapes), AbiValue::Tuple(values))
                }),
                (inner, 0usize..4).prop_map(|((shape, value), len)| {
                    let items = vec![value; len];
                    let fixed = u16::try_from(len).expect("small");
                    if len.is_multiple_of(2) {
                        (AbiShape::Array(Box::new(shape)), AbiValue::Array(items))
                    } else {
                        (
                            AbiShape::FixedArray(Box::new(shape), fixed),
                            AbiValue::Array(items),
                        )
                    }
                }),
            ]
        })
    }

    proptest! {
        #[test]
        fn abi_shape_encode_then_decode_round_trips(cases in vec(case(), 1..4)) {
            let (shapes, values): (Vec<_>, Vec<_>) = cases
                .into_iter()
                .enumerate()
                .map(|(index, (shape, value))| {
                    let name = format!("out{index}");
                    ((Some(name.clone()), shape), (Some(name), value))
                })
                .unzip();
            let outputs = AbiShape::Tuple(shapes);
            let sequence = AbiValue::Tuple(values);
            let data = encode_value(&sequence, &outputs)
                .expect("encodes")
                .abi_encode_sequence()
                .expect("a tuple is a sequence");
            let expected = match sequence {
                AbiValue::Tuple(mut fields) if fields.len() == 1 => {
                    fields.pop().map(|(_, only)| only).expect("one field")
                }
                other => other,
            };
            prop_assert_eq!(decode_outputs(&data, &outputs), Ok(expected));
        }
    }
}
