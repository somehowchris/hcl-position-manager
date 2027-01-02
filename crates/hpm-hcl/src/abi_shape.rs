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

use std::fmt::{self, Write as _};

use alloy_dyn_abi::{DynSolType, DynSolValue};
use alloy_json_abi::{Function, Param, StateMutability};
use alloy_primitives::{Address, B256, Bytes, I256, U256};
use hpm_domain::DiagCode;
use hpm_execution_ir::model::{AbiScalar, AbiShape, AbiValue};
use smallvec::SmallVec;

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
#[cfg(test)]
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
/// Decodes and validates the payload in a single linear pass: every dynamic offset must point
/// exactly where the previous encoding ends (preventing head-aliasing expansion), every scalar
/// word must have canonical zero/sign-extension padding, every dynamic `bytes`/`string` tail
/// must be zero-padded and valid UTF-8 for `string`, and trailing bytes past the canonical end
/// are refused. The returned value carries the shape's component names and has the shape
/// [`output_value_shape`] gives: the only output itself when there is one, else the tuple of all
/// outputs.
///
/// # Errors
///
/// Returns [`AbiShapeError::InvalidShape`] if `outputs` is not a tuple of valid shapes, and
/// [`AbiShapeError::Decode`] if the data does not decode canonically or a value is wider than
/// its type.
pub fn decode_outputs(data: &[u8], outputs: &AbiShape) -> Result<AbiValue, AbiShapeError> {
    let AbiShape::Tuple(components) = outputs else {
        return Err(AbiShapeError::InvalidShape(ShapeDefect::NotASequence));
    };
    let undecodable = || AbiShapeError::Decode {
        ty: type_name(outputs),
    };
    // Zero-plan fast paths for single static scalar, single static-scalar array, and flat static-scalar tuples.
    if let [(_, only)] = components.as_slice() {
        if let Some(scalar) = static_scalar_of(only) {
            validate_shape(only)?;
            let word = (data.len() == WORD)
                .then(|| data.first_chunk::<WORD>())
                .flatten()
                .ok_or_else(undecodable)?;
            return decode_static_scalar_word(scalar, word).ok_or_else(undecodable);
        }
        if let AbiShape::Array(element) = only
            && let Some(scalar) = static_scalar_of(element)
        {
            validate_shape(element)?;
            let header = data.get(..64).ok_or_else(undecodable)?;
            if word_at(header, 0) != Some(WORD) {
                return Err(undecodable());
            }
            let count = word_at(header, WORD).ok_or_else(undecodable)?;
            let body_len = count.checked_mul(WORD).ok_or_else(undecodable)?;
            if 64_usize.checked_add(body_len) != Some(data.len()) {
                return Err(undecodable());
            }
            let (words, rem) = data.get(64..).ok_or_else(undecodable)?.as_chunks::<WORD>();
            if !rem.is_empty() || words.len() != count {
                return Err(undecodable());
            }
            return decode_static_scalar_words(scalar, words)
                .map(AbiValue::Array)
                .ok_or_else(undecodable);
        }
    } else if components
        .iter()
        .all(|(_, c)| static_scalar_of(c).is_some())
    {
        components.iter().try_for_each(|(_, c)| validate_shape(c))?;
        let total = components.len().checked_mul(WORD).ok_or_else(undecodable)?;
        if data.len() != total {
            return Err(undecodable());
        }
        let (words, rem) = data.as_chunks::<WORD>();
        if !rem.is_empty() || words.len() != components.len() {
            return Err(undecodable());
        }
        let mut values = Vec::with_capacity(components.len());
        for ((name, component), word) in components.iter().zip(words) {
            let scalar = static_scalar_of(component).ok_or_else(undecodable)?;
            let value = decode_static_scalar_word(scalar, word).ok_or_else(undecodable)?;
            values.push((name.as_deref().map(String::from), value));
        }
        return Ok(AbiValue::Tuple(values));
    }

    let plan = ShapePlan::compile_sequence(components)?;
    if components.len() == 1 {
        let PlanKind::Tuple { start, .. } = plan.node(0).ok_or_else(undecodable)?.kind else {
            return Err(undecodable());
        };
        let Some(&child) = plan.children_slice(start, 1).first() else {
            return Err(undecodable());
        };
        let Some(child_node) = plan.node(child.node) else {
            return Err(undecodable());
        };
        let (value, consumed) = if child_node.is_dynamic {
            if word_at(data, 0) != Some(WORD) {
                return Err(undecodable());
            }
            let (value, tail_len) =
                decode_plan_dynamic(&plan, child.node, data, WORD).ok_or_else(undecodable)?;
            let total = WORD.checked_add(tail_len).ok_or_else(undecodable)?;
            (value, total)
        } else {
            let expected = child_node.static_size.ok_or_else(undecodable)?;
            if data.len() != expected {
                return Err(undecodable());
            }
            let (words, rem) = data.as_chunks::<WORD>();
            if !rem.is_empty() {
                return Err(undecodable());
            }
            let value =
                decode_plan_static_words(&plan, child.node, words).ok_or_else(undecodable)?;
            (value, expected)
        };
        if consumed != data.len() {
            return Err(undecodable());
        }
        return Ok(value);
    }
    let (values, consumed) = decode_plan_tuple(&plan, 0, data, 0).ok_or_else(undecodable)?;
    if consumed != data.len() {
        return Err(undecodable());
    }
    Ok(AbiValue::Tuple(values))
}

/// Decoded named ABI tuple fields.
type NamedAbiValues = Vec<(Option<String>, AbiValue)>;

#[inline]
const fn static_scalar_of(shape: &AbiShape) -> Option<AbiScalar> {
    match *shape {
        AbiShape::Scalar(s) if !matches!(s, AbiScalar::Bytes | AbiScalar::String) => Some(s),
        _ => None,
    }
}

/// Zeroed 32-byte word for canonical zero-padding checks.
const ZERO_WORD: [u8; WORD] = [0_u8; WORD];

/// Views a 32-byte slice as four native-endian `u64` lanes for endian-independent bitwise masks.
#[inline]
const fn bytes_to_ne_u64x4(word: &[u8; WORD]) -> [u64; 4] {
    let (chunks, _) = word.as_chunks::<8>();
    match chunks {
        [a, b, c, d] => [
            u64::from_ne_bytes(*a),
            u64::from_ne_bytes(*b),
            u64::from_ne_bytes(*c),
            u64::from_ne_bytes(*d),
        ],
        _ => [0; 4],
    }
}

/// Returns a `U256` with the lowest `k` bits set to `1` and the upper `256 - k` bits `0`.
#[inline]
fn u256_low_bits_mask(k: usize) -> U256 {
    let mut limbs = [0_u64; 4];
    for (i, limb) in limbs.iter_mut().enumerate() {
        let rem = k.saturating_sub(i.saturating_mul(64));
        *limb = if rem >= 64 {
            u64::MAX
        } else if rem == 0 {
            0
        } else {
            u64::MAX.wrapping_shr(u32::try_from(64_usize.saturating_sub(rem)).unwrap_or(0))
        };
    }
    U256::from_limbs(limbs)
}

/// Native-endian lane mask whose bits are 1 in the forbidden high-padding bytes of `uint<bits>`.
#[inline]
fn uint_forbidden_mask_ne(bits: u16) -> [u64; 4] {
    let mask = !u256_low_bits_mask(usize::from(bits));
    bytes_to_ne_u64x4(&mask.to_be_bytes::<WORD>())
}

/// Native-endian lane mask covering the sign bit and all high-padding bits of `int<bits>` (`bits < 256`).
#[inline]
fn int_sign_pad_mask_ne(bits: u16) -> [u64; 4] {
    let mask = !u256_low_bits_mask(usize::from(bits).saturating_sub(1));
    bytes_to_ne_u64x4(&mask.to_be_bytes::<WORD>())
}

/// Native-endian lane mask covering the trailing zero-padding bytes of `bytes<len>` (`1 <= len <= 31`).
#[inline]
fn fixed_bytes_tail_mask_ne(len: u8) -> [u64; 4] {
    let tail_bits = usize::from(MAX_FIXED_BYTES.saturating_sub(len)).saturating_mul(8);
    let mask = u256_low_bits_mask(tail_bits);
    bytes_to_ne_u64x4(&mask.to_be_bytes::<WORD>())
}

#[inline]
fn word_top12_or(word: &[u8; WORD]) -> u64 {
    let hi = word
        .first_chunk::<8>()
        .map_or(u64::MAX, |c| u64::from_ne_bytes(*c));
    let lo = word
        .get(8..12)
        .and_then(|s| s.first_chunk::<4>())
        .map_or(u32::MAX, |c| u32::from_ne_bytes(*c));
    hi | u64::from(lo)
}

#[inline]
fn word_tail20(word: &[u8; WORD]) -> [u8; 20] {
    word.last_chunk::<20>().copied().unwrap_or([0_u8; 20])
}

#[inline]
fn word_tail8_be(word: &[u8; WORD]) -> u64 {
    word.last_chunk::<8>()
        .map_or(u64::MAX, |c| u64::from_be_bytes(*c))
}

#[inline]
fn word_as_usize(word: &[u8; WORD]) -> Option<usize> {
    let [w0, w1, w2, _] = bytes_to_ne_u64x4(word);
    if (w0 | w1 | w2) != 0 {
        return None;
    }
    usize::try_from(word_tail8_be(word)).ok()
}

#[inline]
fn word_slice_at(data: &[u8], at: usize) -> Option<&[u8; WORD]> {
    data.get(at..at.checked_add(WORD)?)?.first_chunk::<WORD>()
}

/// Decodes one canonical 32-byte static scalar word using register-wide padding checks.
#[inline]
fn decode_static_scalar_word(scalar: AbiScalar, word: &[u8; WORD]) -> Option<AbiValue> {
    match scalar {
        AbiScalar::Bool => {
            let [w0, w1, w2, _] = bytes_to_ne_u64x4(word);
            let tail = word_tail8_be(word);
            ((w0 | w1 | w2) == 0 && tail <= 1).then_some(AbiValue::Bool(tail == 1))
        }
        AbiScalar::Address => {
            (word_top12_or(word) == 0).then(|| AbiValue::Address(Address::from(word_tail20(word))))
        }
        AbiScalar::Uint(bits) => {
            let value = U256::from_be_bytes(*word);
            if bits < MAX_INT_BITS && value.bit_len() > usize::from(bits) {
                return None;
            }
            Some(AbiValue::Uint(value, bits))
        }
        AbiScalar::Int(bits) => {
            let value = I256::from_raw(U256::from_be_bytes(*word));
            if bits < MAX_INT_BITS && !fits_signed(value, bits) {
                return None;
            }
            Some(AbiValue::Int(value, bits))
        }
        AbiScalar::FixedBytes(len) => {
            let raw = B256::from(*word);
            if len < MAX_FIXED_BYTES && !tail_is_zero(&raw, len) {
                return None;
            }
            Some(AbiValue::FixedBytes(raw, len))
        }
        AbiScalar::Bytes | AbiScalar::String => None,
    }
}

#[inline]
fn all_words_masked_zero(words: &[[u8; WORD]], [m0, m1, m2, m3]: [u64; 4]) -> bool {
    let mut bad = 0_u64;
    for w in words {
        let [w0, w1, w2, w3] = bytes_to_ne_u64x4(w);
        bad |= (w0 & m0) | (w1 & m1) | (w2 & m2) | (w3 & m3);
    }
    bad == 0
}

/// Decodes a contiguous slice of canonical 32-byte static scalar words with the scalar dispatch
/// and bitmask validation hoisted outside the loop so LLVM emits a branchless `TrustedLen` build.
fn decode_static_scalar_words(scalar: AbiScalar, words: &[[u8; WORD]]) -> Option<Vec<AbiValue>> {
    match scalar {
        AbiScalar::Uint(bits) => {
            if bits < MAX_INT_BITS && !all_words_masked_zero(words, uint_forbidden_mask_ne(bits)) {
                return None;
            }
            Some(
                words
                    .iter()
                    .map(|w| AbiValue::Uint(U256::from_be_bytes(*w), bits))
                    .collect(),
            )
        }
        AbiScalar::Int(bits) => {
            if bits < MAX_INT_BITS {
                let [m0, m1, m2, m3] = int_sign_pad_mask_ne(bits);
                let mut bad = 0_u64;
                for w in words {
                    let [w0, w1, w2, w3] = bytes_to_ne_u64x4(w);
                    let (x0, x1, x2, x3) = (w0 & m0, w1 & m1, w2 & m2, w3 & m3);
                    let nz = (x0 | x1 | x2 | x3) != 0;
                    let no = ((x0 ^ m0) | (x1 ^ m1) | (x2 ^ m2) | (x3 ^ m3)) != 0;
                    bad |= u64::from(nz && no);
                }
                if bad != 0 {
                    return None;
                }
            }
            Some(
                words
                    .iter()
                    .map(|w| AbiValue::Int(I256::from_raw(U256::from_be_bytes(*w)), bits))
                    .collect(),
            )
        }
        AbiScalar::Address => {
            let mut bad = 0_u64;
            for w in words {
                bad |= word_top12_or(w);
            }
            (bad == 0).then(|| {
                words
                    .iter()
                    .map(|w| AbiValue::Address(Address::from(word_tail20(w))))
                    .collect()
            })
        }
        AbiScalar::Bool => {
            let mut bad = 0_u64;
            for w in words {
                let [w0, w1, w2, _] = bytes_to_ne_u64x4(w);
                bad |= w0 | w1 | w2 | u64::from(word_tail8_be(w) > 1);
            }
            (bad == 0).then(|| {
                words
                    .iter()
                    .map(|w| AbiValue::Bool(w.last().copied() == Some(1)))
                    .collect()
            })
        }
        AbiScalar::FixedBytes(len) => {
            if len < MAX_FIXED_BYTES && !all_words_masked_zero(words, fixed_bytes_tail_mask_ne(len))
            {
                return None;
            }
            Some(
                words
                    .iter()
                    .map(|w| AbiValue::FixedBytes(B256::from(*w), len))
                    .collect(),
            )
        }
        AbiScalar::Bytes | AbiScalar::String => None,
    }
}

/// Decodes a canonical static value from its pre-sliced 32-byte words using a compiled `ShapePlan`.
fn decode_plan_static_words(
    plan: &ShapePlan<'_>,
    node_id: usize,
    words: &[[u8; WORD]],
) -> Option<AbiValue> {
    let node = plan.node(node_id)?;
    match node.kind {
        PlanKind::Scalar(scalar) => {
            let [word] = words else {
                return None;
            };
            decode_static_scalar_word(scalar, word)
        }
        PlanKind::FixedArray { elem, len } => {
            let count = usize::from(len);
            let elem_node = plan.node(elem)?;
            if let PlanKind::Scalar(scalar) = elem_node.kind {
                if words.len() != count {
                    return None;
                }
                return decode_static_scalar_words(scalar, words).map(AbiValue::Array);
            }
            let elem_words = elem_node.static_size?.checked_div(WORD)?;
            if words.len() != count.checked_mul(elem_words)? || elem_words == 0 {
                return None;
            }
            let mut items = Vec::with_capacity(count);
            for chunk in words.chunks_exact(elem_words) {
                items.push(decode_plan_static_words(plan, elem, chunk)?);
            }
            Some(AbiValue::Array(items))
        }
        PlanKind::Tuple { start, len, .. } => {
            decode_plan_static_tuple_words(plan, start, len, words).map(AbiValue::Tuple)
        }
        PlanKind::Array { .. } => None,
    }
}

/// Decodes a static tuple from its pre-sliced 32-byte words without recursive shape traversal.
fn decode_plan_static_tuple_words(
    plan: &ShapePlan<'_>,
    start: usize,
    len: usize,
    words: &[[u8; WORD]],
) -> Option<NamedAbiValues> {
    let children = plan.children_slice(start, len);
    let mut values = Vec::with_capacity(children.len());
    let mut cursor = 0_usize;
    for child in children {
        let child_node = plan.node(child.node)?;
        let value = match child_node.kind {
            PlanKind::Scalar(scalar) => {
                let word = words.get(cursor)?;
                cursor = cursor.checked_add(1)?;
                decode_static_scalar_word(scalar, word)?
            }
            PlanKind::FixedArray { .. } | PlanKind::Tuple { .. } => {
                let total_words = child_node.static_size?.checked_div(WORD)?;
                let end = cursor.checked_add(total_words)?;
                let slice = words.get(cursor..end)?;
                cursor = end;
                decode_plan_static_words(plan, child.node, slice)?
            }
            PlanKind::Array { .. } => return None,
        };
        values.push((child.name.map(String::from), value));
    }
    (cursor == words.len()).then_some(values)
}

/// Decodes a canonical head/tail tuple sequence starting at `start` in `data`, returning the
/// named field values and the total canonical byte length consumed.
fn decode_plan_tuple(
    plan: &ShapePlan<'_>,
    node_id: usize,
    data: &[u8],
    start: usize,
) -> Option<(NamedAbiValues, usize)> {
    let PlanKind::Tuple {
        start: child_start,
        len,
        heads_len,
        any_dynamic,
        ..
    } = plan.node(node_id)?.kind
    else {
        return None;
    };
    let heads = heads_len?;
    let heads_end = start.checked_add(heads)?;
    if heads_end > data.len() {
        return None;
    }
    if !any_dynamic {
        let body = data.get(start..heads_end)?;
        let (words, rem) = body.as_chunks::<WORD>();
        if !rem.is_empty() {
            return None;
        }
        let values = decode_plan_static_tuple_words(plan, child_start, len, words)?;
        return Some((values, heads));
    }
    let children = plan.children_slice(child_start, len);
    let mut values = Vec::with_capacity(children.len());
    let mut tail = heads;
    let mut head = start;
    for child in children {
        let child_node = plan.node(child.node)?;
        let value = if child_node.is_dynamic {
            if word_at(data, head)? != tail {
                return None;
            }
            let at = start.checked_add(tail)?;
            let (value, consumed) = decode_plan_dynamic(plan, child.node, data, at)?;
            tail = tail.checked_add(consumed)?;
            head = head.checked_add(WORD)?;
            value
        } else if let PlanKind::Scalar(scalar) = child_node.kind {
            let word = word_slice_at(data, head)?;
            head = head.checked_add(WORD)?;
            decode_static_scalar_word(scalar, word)?
        } else {
            let sz = child_node.static_size?;
            let end = head.checked_add(sz)?;
            let slice = data.get(head..end)?;
            let (words, rem) = slice.as_chunks::<WORD>();
            if !rem.is_empty() {
                return None;
            }
            head = end;
            decode_plan_static_words(plan, child.node, words)?
        };
        values.push((child.name.map(String::from), value));
    }
    (start.checked_add(tail)? <= data.len()).then_some((values, tail))
}

/// Decodes a canonical dynamic value at `at` in `data` using a compiled `ShapePlan`.
fn decode_plan_dynamic(
    plan: &ShapePlan<'_>,
    node_id: usize,
    data: &[u8],
    at: usize,
) -> Option<(AbiValue, usize)> {
    let node = plan.node(node_id)?;
    match node.kind {
        PlanKind::Scalar(AbiScalar::Bytes) => {
            let (payload, total) = decode_dynamic_bytes_slice(data, at)?;
            Some((AbiValue::Bytes(Bytes::copy_from_slice(payload)), total))
        }
        PlanKind::Scalar(AbiScalar::String) => {
            let (payload, total) = decode_dynamic_bytes_slice(data, at)?;
            let text = std::str::from_utf8(payload).ok()?;
            Some((AbiValue::Text(String::from(text)), total))
        }
        PlanKind::Array { elem } => {
            let count = word_at(data, at)?;
            let body = at.checked_add(WORD)?;
            let (items, consumed) = decode_plan_array_body(plan, elem, count, data, body)?;
            Some((AbiValue::Array(items), WORD.checked_add(consumed)?))
        }
        PlanKind::FixedArray { elem, len } => {
            let (items, consumed) = decode_plan_array_body(plan, elem, usize::from(len), data, at)?;
            Some((AbiValue::Array(items), consumed))
        }
        PlanKind::Tuple { .. } => {
            let (values, consumed) = decode_plan_tuple(plan, node_id, data, at)?;
            Some((AbiValue::Tuple(values), consumed))
        }
        PlanKind::Scalar(scalar) => {
            let word = word_slice_at(data, at)?;
            decode_static_scalar_word(scalar, word).map(|v| (v, WORD))
        }
    }
}

/// Decodes the length-prefixed, zero-padded payload slice of a canonical `bytes` or `string`.
fn decode_dynamic_bytes_slice(data: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let len = word_at(data, at)?;
    let padded = len.div_ceil(WORD).checked_mul(WORD)?;
    let total = WORD.checked_add(padded)?;
    let payload_start = at.checked_add(WORD)?;
    let payload_end = payload_start.checked_add(len)?;
    let padded_end = at.checked_add(total)?;
    let payload = data.get(payload_start..payload_end)?;
    let padding = data.get(payload_end..padded_end)?;
    if ZERO_WORD.get(..padding.len()) != Some(padding) {
        return None;
    }
    Some((payload, total))
}

/// Decodes `count` elements of `elem_id` starting at `start` (without any leading length word).
fn decode_plan_array_body(
    plan: &ShapePlan<'_>,
    elem_id: usize,
    count: usize,
    data: &[u8],
    start: usize,
) -> Option<(Vec<AbiValue>, usize)> {
    let elem_node = plan.node(elem_id)?;
    let elem_head = if elem_node.is_dynamic {
        WORD
    } else {
        elem_node.static_size?
    };
    let least = count.checked_mul(elem_head)?;
    if least > data.len().checked_sub(start)? || (least == 0 && count > 0) {
        return None;
    }
    if !elem_node.is_dynamic {
        let body = data.get(start..start.checked_add(least)?)?;
        let (words, rem) = body.as_chunks::<WORD>();
        if !rem.is_empty() {
            return None;
        }
        if let PlanKind::Scalar(scalar) = elem_node.kind {
            return decode_static_scalar_words(scalar, words).map(|items| (items, least));
        }
        let elem_words = elem_head.checked_div(WORD)?;
        if elem_words == 0 {
            return None;
        }
        let mut items = Vec::with_capacity(count);
        for chunk in words.chunks_exact(elem_words) {
            items.push(decode_plan_static_words(plan, elem_id, chunk)?);
        }
        return Some((items, least));
    }
    let mut items = Vec::with_capacity(count);
    let mut tail = least;
    let mut head = start;
    for _ in 0..count {
        if word_at(data, head)? != tail {
            return None;
        }
        let at = start.checked_add(tail)?;
        let (item, consumed) = decode_plan_dynamic(plan, elem_id, data, at)?;
        tail = tail.checked_add(consumed)?;
        head = head.checked_add(WORD)?;
        items.push(item);
    }
    (start.checked_add(tail)? <= data.len()).then_some((items, tail))
}

#[cfg(test)]
fn decode_tuple_sequence(
    components: &[(Option<String>, AbiShape)],
    data: &[u8],
    start: usize,
) -> Option<(NamedAbiValues, usize)> {
    let plan = ShapePlan::compile_sequence(components).ok()?;
    decode_plan_tuple(&plan, 0, data, start)
}

/// The word at `at` in `data` as a `usize`, if it is in range and fits.
#[inline]
fn word_at(data: &[u8], at: usize) -> Option<usize> {
    word_as_usize(word_slice_at(data, at)?)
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
fn parse_path(path: &str) -> Result<SmallVec<[Step<'_>; 8]>, AbiShapeError> {
    let malformed = || AbiShapeError::UnknownProjection {
        step: String::from(path),
        ty: String::from("a projection path"),
    };
    let mut steps = SmallVec::new();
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
    match shape {
        AbiShape::Scalar(scalar) => {
            validate_shape(shape)?;
            if let Some(encoded) = encode_scalar_fast(value, *scalar) {
                return Ok(encoded);
            }
            Encoder::default().scalar(value, *scalar, shape)
        }
        AbiShape::Array(element) if matches!(element.as_ref(), AbiShape::Scalar(_)) => {
            validate_shape(element)?;
            let AbiValue::Array(items) = value else {
                return Err(Encoder::default().kind(value, shape));
            };
            let AbiShape::Scalar(scalar) = *element.as_ref() else {
                return Err(Encoder::default().kind(value, shape));
            };
            Encoder::default()
                .encode_scalar_array(items, scalar, element)
                .map(DynSolValue::Array)
        }
        AbiShape::FixedArray(element, len) if matches!(element.as_ref(), AbiShape::Scalar(_)) => {
            if *len == 0 {
                return Err(AbiShapeError::InvalidShape(ShapeDefect::ZeroLengthArray));
            }
            validate_shape(element)?;
            let AbiValue::Array(items) = value else {
                return Err(Encoder::default().kind(value, shape));
            };
            if items.len() != usize::from(*len) {
                return Err(Encoder::default().mismatch(Mismatch::Length {
                    expected: usize::from(*len),
                    found: items.len(),
                }));
            }
            let AbiShape::Scalar(scalar) = *element.as_ref() else {
                return Err(Encoder::default().kind(value, shape));
            };
            Encoder::default()
                .encode_scalar_array(items, scalar, element)
                .map(DynSolValue::FixedArray)
        }
        _ => {
            let (mut plan, root_id) = ShapePlan::compile_value(shape)?;
            let mut perm_pool: SmallVec<[usize; 64]> = SmallVec::new();
            Encoder::default().encode_plan_value(&mut plan, root_id, value, &mut perm_pool)
        }
    }
}

/// Encodes a call: the selector, then `args` encoded as the parameter tuple `inputs` (by
/// position, each argument with [`encode_value`]'s rules).
///
/// Validates all arguments and precomputes the exact encoded size (plus named-tuple field
/// permutations) in one zero-copy pass over a precompiled `ShapePlan`, then allocates a single
/// zero-initialized output buffer starting with `selector` and writes ABI words directly.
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
    let AbiShape::Tuple(params) = inputs else {
        return Err(AbiShapeError::InvalidShape(ShapeDefect::NotASequence));
    };
    // Ultra-fast zero-plan path for flat static-scalar parameter lists (e.g., ERC-20 approve/transfer).
    if let Some(calldata) = try_encode_static_scalar_call(selector, args, params)? {
        return Ok(calldata);
    }
    // Single-pass zero-plan fast path for a single dynamic array of static scalars.
    if let Some(calldata) = try_encode_single_scalar_array_call(selector, args, params)? {
        return Ok(calldata);
    }
    let mut plan = ShapePlan::compile_sequence(params)?;
    let mut encoder = Encoder::default();
    if params.len() != args.len() {
        return Err(encoder.mismatch(Mismatch::Length {
            expected: params.len(),
            found: args.len(),
        }));
    }
    // Single-pass static-element array encoder (e.g., `tuple[]` of static structs, positional or
    // named with cached permutations); falls back cleanly to the 2-pass encoder on any mismatch
    // so diagnostics remain byte-for-byte identical.
    if let Some(calldata) = try_encode_single_static_array_plan(selector, args, &mut plan) {
        return Ok(calldata);
    }
    plan.clear_cached_perms();
    let mut orders = TupleOrderLog::default();
    let (body_size, any_dynamic) =
        encoder.measure_plan_sequence(&mut plan, 0, args, &mut orders)?;
    let total_len = 4_usize.checked_add(body_size).ok_or_else(|| {
        encoder.mismatch(Mismatch::OutOfRange {
            expected: String::from("ABI call size"),
        })
    })?;
    let mut calldata = vec![0_u8; total_len];
    if let Some(head) = calldata.get_mut(..4) {
        head.copy_from_slice(&selector);
    }
    let mut cursor = OrderCursor::new(&orders);
    if any_dynamic {
        write_plan_sequence(&mut calldata, 4, &plan, 0, args, &mut cursor);
    } else {
        write_plan_static_sequence(&mut calldata, 4, &plan, 0, args, &mut cursor);
    }
    Ok(Bytes::from(calldata))
}

/// Allocates a pre-zeroed calldata buffer for a single dynamic array argument (`selector`,
/// head offset `32`, length `count`, and `count * elem_size` zeroed body bytes).
fn alloc_single_array_calldata(
    selector: [u8; 4],
    count: usize,
    elem_size: usize,
) -> Option<Vec<u8>> {
    let total_len = 68_usize.checked_add(count.checked_mul(elem_size)?)?;
    let mut calldata = vec![0_u8; total_len];
    if let Some(head) = calldata.get_mut(..4) {
        head.copy_from_slice(&selector);
    }
    write_usize_word_at(&mut calldata, 4, WORD);
    write_usize_word_at(&mut calldata, 36, count);
    Some(calldata)
}

/// Single-pass zero-plan fast path for a single `T[]` parameter where `T` is a static scalar.
fn try_encode_single_scalar_array_call(
    selector: [u8; 4],
    args: &[AbiValue],
    params: &[(Option<String>, AbiShape)],
) -> Result<Option<Bytes>, AbiShapeError> {
    let [(_, AbiShape::Array(elem))] = params else {
        return Ok(None);
    };
    let Some(scalar) = static_scalar_of(elem) else {
        return Ok(None);
    };
    validate_shape(elem)?;
    let [AbiValue::Array(items)] = args else {
        return Ok(None);
    };
    let Some(mut calldata) = alloc_single_array_calldata(selector, items.len(), WORD) else {
        return Ok(None);
    };
    let Some(body) = calldata.get_mut(68..) else {
        return Ok(None);
    };
    let (slots, rem) = body.as_chunks_mut::<WORD>();
    if !rem.is_empty()
        || slots.len() != items.len()
        || !write_validated_static_scalar_slots(slots, scalar, items)
    {
        return Ok(None);
    }
    Ok(Some(Bytes::from(calldata)))
}

/// Validates and writes `items` as canonical 32-byte words of `scalar` into pre-zeroed `slots`
/// in a single hoisted pass, returning `false` on any mismatch to fall back to `Encoder`.
fn write_validated_static_scalar_slots(
    slots: &mut [[u8; WORD]],
    scalar: AbiScalar,
    items: &[AbiValue],
) -> bool {
    match scalar {
        AbiScalar::Uint(bits) => {
            let max_bits = usize::from(bits);
            for (item, slot) in items.iter().zip(slots) {
                let AbiValue::Uint(word, _) = item else {
                    return false;
                };
                if bits < MAX_INT_BITS && word.bit_len() > max_bits {
                    return false;
                }
                *slot = word.to_be_bytes::<WORD>();
            }
            true
        }
        AbiScalar::Int(bits) => {
            let mask = (bits < MAX_INT_BITS)
                .then(|| !u256_low_bits_mask(usize::from(bits).saturating_sub(1)));
            for (item, slot) in items.iter().zip(slots) {
                let AbiValue::Int(word, _) = item else {
                    return false;
                };
                let raw = word.into_raw();
                if let Some(m) = mask {
                    let masked = raw & m;
                    if !masked.is_zero() && masked != m {
                        return false;
                    }
                }
                *slot = raw.to_be_bytes::<WORD>();
            }
            true
        }
        AbiScalar::Address => {
            for (item, slot) in items.iter().zip(slots) {
                let AbiValue::Address(addr) = item else {
                    return false;
                };
                if let Some(tail) = slot.last_chunk_mut::<20>() {
                    *tail = addr.0.0;
                }
            }
            true
        }
        AbiScalar::Bool => {
            for (item, slot) in items.iter().zip(slots) {
                let AbiValue::Bool(flag) = item else {
                    return false;
                };
                if let Some(last) = slot.last_mut() {
                    *last = u8::from(*flag);
                }
            }
            true
        }
        AbiScalar::FixedBytes(len) => {
            let mask = (len < MAX_FIXED_BYTES).then(|| fixed_bytes_tail_mask_ne(len));
            for (item, slot) in items.iter().zip(slots) {
                let AbiValue::FixedBytes(word, vlen) = item else {
                    return false;
                };
                if *vlen != len {
                    return false;
                }
                if let Some([m0, m1, m2, m3]) = mask {
                    let [w0, w1, w2, w3] = bytes_to_ne_u64x4(&word.0);
                    if ((w0 & m0) | (w1 & m1) | (w2 & m2) | (w3 & m3)) != 0 {
                        return false;
                    }
                }
                *slot = word.0;
            }
            true
        }
        AbiScalar::Bytes | AbiScalar::String => false,
    }
}

/// Single-pass encoder for a single `T[]` parameter where `T` is a static compound type (struct
/// or fixed array), supporting both positional and out-of-order named structs via per-node cached
/// permutations. Returns `None` on any mismatch so the 2-pass encoder emits identical diagnostics.
fn try_encode_single_static_array_plan(
    selector: [u8; 4],
    args: &[AbiValue],
    plan: &mut ShapePlan<'_>,
) -> Option<Bytes> {
    let [AbiValue::Array(items)] = args else {
        return None;
    };
    let PlanKind::Tuple { start, len: 1, .. } = plan.node(0)?.kind else {
        return None;
    };
    let &root_child = plan.children_slice(start, 1).first()?;
    let PlanKind::Array { elem } = plan.node(root_child.node)?.kind else {
        return None;
    };
    let elem_size = plan.node(elem)?.static_size?;
    let elem_words = elem_size.checked_div(WORD)?;
    if elem_words == 0 {
        return None;
    }
    let mut calldata = alloc_single_array_calldata(selector, items.len(), elem_size)?;
    let (slots, rem) = calldata.get_mut(68..)?.as_chunks_mut::<WORD>();
    if !rem.is_empty() {
        return None;
    }
    let mut perm_pool: SmallVec<[usize; 64]> = SmallVec::new();
    for (item, chunk) in items.iter().zip(slots.chunks_exact_mut(elem_words)) {
        if !write_validated_plan_static_slots(chunk, plan, elem, item, &mut perm_pool) {
            return None;
        }
    }
    Some(Bytes::from(calldata))
}

#[inline]
fn write_validated_static_scalar_slot(
    slot: &mut [u8; WORD],
    scalar: AbiScalar,
    value: &AbiValue,
) -> bool {
    match (scalar, value) {
        (AbiScalar::Uint(bits), AbiValue::Uint(word, _)) => {
            if bits < MAX_INT_BITS && word.bit_len() > usize::from(bits) {
                return false;
            }
            *slot = word.to_be_bytes::<WORD>();
            true
        }
        (AbiScalar::Int(bits), AbiValue::Int(word, _)) => {
            if bits < MAX_INT_BITS && !fits_signed(*word, bits) {
                return false;
            }
            *slot = word.into_raw().to_be_bytes::<WORD>();
            true
        }
        (AbiScalar::Address, AbiValue::Address(addr)) => {
            if let Some(tail) = slot.last_chunk_mut::<20>() {
                *tail = addr.0.0;
            }
            true
        }
        (AbiScalar::Bool, AbiValue::Bool(flag)) => {
            if let Some(last) = slot.last_mut() {
                *last = u8::from(*flag);
            }
            true
        }
        (AbiScalar::FixedBytes(len), AbiValue::FixedBytes(word, vlen)) => {
            if *vlen != len || (len < MAX_FIXED_BYTES && !tail_is_zero(word, len)) {
                return false;
            }
            *slot = word.0;
            true
        }
        _ => false,
    }
}

fn write_validated_plan_static_slots(
    slots: &mut [[u8; WORD]],
    plan: &mut ShapePlan<'_>,
    node_id: usize,
    value: &AbiValue,
    perm_pool: &mut SmallVec<[usize; 64]>,
) -> bool {
    let Some(kind) = plan.node(node_id).map(|n| n.kind) else {
        return false;
    };
    match (kind, value) {
        (PlanKind::Scalar(scalar), _) => {
            let [slot] = slots else {
                return false;
            };
            write_validated_static_scalar_slot(slot, scalar, value)
        }
        (PlanKind::FixedArray { elem, len }, AbiValue::Array(items)) => {
            if items.len() != usize::from(len) {
                return false;
            }
            let Some(elem_node) = plan.node(elem) else {
                return false;
            };
            if let PlanKind::Scalar(scalar) = elem_node.kind {
                return slots.len() == items.len()
                    && write_validated_static_scalar_slots(slots, scalar, items);
            }
            let Some(elem_words) = elem_node.static_size.and_then(|s| s.checked_div(WORD)) else {
                return false;
            };
            if elem_words == 0 || slots.len() != items.len().saturating_mul(elem_words) {
                return false;
            }
            for (item, chunk) in items.iter().zip(slots.chunks_exact_mut(elem_words)) {
                if !write_validated_plan_static_slots(chunk, plan, elem, item, perm_pool) {
                    return false;
                }
            }
            true
        }
        (
            PlanKind::Tuple {
                start,
                len,
                cached_perms,
                ..
            },
            AbiValue::Tuple(fields),
        ) => {
            if fields.len() != len {
                return false;
            }
            let children = plan.children_slice(start, len);
            let positional = fields.iter().all(|(fname, _)| fname.is_none())
                || fields
                    .iter()
                    .zip(children)
                    .all(|((fname, _), child)| fname.as_deref() == child.name);
            if positional {
                return write_validated_plan_static_tuple_order(
                    slots, plan, start, len, fields, None, perm_pool,
                );
            }
            let perm_start = if let Some(hit) =
                find_cached_tuple_perm(cached_perms, len, children, fields, perm_pool)
            {
                hit
            } else {
                let Some(built) = resolve_static_tuple_perm(children, fields, perm_pool) else {
                    return false;
                };
                plan.record_cached_tuple_perm(node_id, built);
                built
            };
            write_validated_plan_static_tuple_order(
                slots,
                plan,
                start,
                len,
                fields,
                Some(perm_start),
                perm_pool,
            )
        }
        _ => false,
    }
}

fn resolve_static_tuple_perm(
    children: &[PlanChild<'_>],
    fields: &[(Option<String>, AbiValue)],
    perm_pool: &mut SmallVec<[usize; 64]>,
) -> Option<usize> {
    if fields.len() <= 32 {
        let lookup = StackFieldLookup::build(fields).ok()?;
        resolve_static_tuple_perm_with_lookup(children, lookup, perm_pool)
    } else {
        let lookup = HeapFieldLookup::build(fields).ok()?;
        resolve_static_tuple_perm_with_lookup(children, lookup, perm_pool)
    }
}

fn resolve_static_tuple_perm_with_lookup<'v, L: FieldLookup<'v>>(
    children: &[PlanChild<'_>],
    mut lookup: L,
    perm_pool: &mut SmallVec<[usize; 64]>,
) -> Option<usize> {
    let start = perm_pool.len();
    perm_pool.reserve(children.len());
    for child in children {
        let name = child.name?;
        let (f_idx, _) = lookup.take(name)?;
        perm_pool.push(f_idx);
    }
    if lookup.first_extra().is_some() {
        perm_pool.truncate(start);
        return None;
    }
    Some(start)
}

fn write_validated_plan_static_tuple_order(
    slots: &mut [[u8; WORD]],
    plan: &mut ShapePlan<'_>,
    start: usize,
    len: usize,
    fields: &[(Option<String>, AbiValue)],
    perm_start: Option<usize>,
    perm_pool: &mut SmallVec<[usize; 64]>,
) -> bool {
    // Tight zero-indirection fast path when the tuple consists exclusively of static scalars
    // (`slots.len() == len`), eliminating per-field `plan.children` / `perm_pool` / `slots` bounds
    // checks and recursive dispatch.
    if slots.len() == len {
        let children = plan.children_slice(start, len);
        if let Some(p_start) = perm_start {
            let Some(perm) = perm_pool.get(p_start..p_start.saturating_add(len)) else {
                return false;
            };
            for ((child, &f_idx), slot) in children.iter().zip(perm).zip(slots.iter_mut()) {
                let Some((_, field)) = fields.get(f_idx) else {
                    return false;
                };
                let Some(PlanKind::Scalar(scalar)) = plan.node(child.node).map(|n| n.kind) else {
                    return false;
                };
                if !write_validated_static_scalar_slot(slot, scalar, field) {
                    return false;
                }
            }
            return true;
        }
        for ((child, (_, field)), slot) in children.iter().zip(fields).zip(slots.iter_mut()) {
            let Some(PlanKind::Scalar(scalar)) = plan.node(child.node).map(|n| n.kind) else {
                return false;
            };
            if !write_validated_static_scalar_slot(slot, scalar, field) {
                return false;
            }
        }
        return true;
    }

    let mut cursor = 0_usize;
    for pos in 0..len {
        let Some(&child) = plan.children.get(start.saturating_add(pos)) else {
            return false;
        };
        let f_idx = match perm_start {
            Some(p_start) => {
                let Some(&mapped) = perm_pool.get(p_start.saturating_add(pos)) else {
                    return false;
                };
                mapped
            }
            None => pos,
        };
        let Some((_, field)) = fields.get(f_idx) else {
            return false;
        };
        let Some((child_kind, child_static_size)) =
            plan.node(child.node).map(|n| (n.kind, n.static_size))
        else {
            return false;
        };
        if let PlanKind::Scalar(scalar) = child_kind {
            let Some(slot) = slots.get_mut(cursor) else {
                return false;
            };
            cursor = cursor.saturating_add(1);
            if !write_validated_static_scalar_slot(slot, scalar, field) {
                return false;
            }
        } else {
            let Some(w) = child_static_size.and_then(|s| s.checked_div(WORD)) else {
                return false;
            };
            let end = cursor.saturating_add(w);
            let Some(sub) = slots.get_mut(cursor..end) else {
                return false;
            };
            cursor = end;
            if !write_validated_plan_static_slots(sub, plan, child.node, field, perm_pool) {
                return false;
            }
        }
    }
    cursor == slots.len()
}

/// Fast path for flat sequences of static scalars: validates shape defects first (preserving
/// `InvalidShape` precedence over `Mismatch::Length`), checks argument count, validates values,
/// and writes directly into a single pre-zeroed buffer without compiling a `ShapePlan`.
fn try_encode_static_scalar_call(
    selector: [u8; 4],
    args: &[AbiValue],
    params: &[(Option<String>, AbiShape)],
) -> Result<Option<Bytes>, AbiShapeError> {
    for (_, param) in params {
        let AbiShape::Scalar(scalar) = param else {
            return Ok(None);
        };
        if matches!(scalar, AbiScalar::Bytes | AbiScalar::String) {
            return Ok(None);
        }
    }
    for (_, param) in params {
        validate_shape(param)?;
    }
    if params.len() != args.len() {
        return Err(AbiShapeError::Mismatch {
            path: String::new(),
            problem: Mismatch::Length {
                expected: params.len(),
                found: args.len(),
            },
        });
    }
    let body_size = params
        .len()
        .checked_mul(WORD)
        .ok_or_else(|| AbiShapeError::Mismatch {
            path: String::new(),
            problem: Mismatch::OutOfRange {
                expected: String::from("ABI call size"),
            },
        })?;
    let total_len = 4_usize
        .checked_add(body_size)
        .ok_or_else(|| AbiShapeError::Mismatch {
            path: String::new(),
            problem: Mismatch::OutOfRange {
                expected: String::from("ABI call size"),
            },
        })?;
    let mut calldata = vec![0_u8; total_len];
    if let Some(head) = calldata.get_mut(..4) {
        head.copy_from_slice(&selector);
    }
    let mut pos = 4_usize;
    for (position, ((name, param), arg)) in params.iter().zip(args).enumerate() {
        let AbiShape::Scalar(scalar) = *param else {
            return Ok(None);
        };
        if let Err(problem) = write_validated_static_scalar(&mut calldata, pos, arg, scalar, param)
        {
            let path = name
                .as_deref()
                .map_or_else(|| format!("[{position}]"), String::from);
            return Err(AbiShapeError::Mismatch { path, problem });
        }
        pos = pos.saturating_add(WORD);
    }
    Ok(Some(Bytes::from(calldata)))
}

fn write_validated_static_scalar(
    out: &mut [u8],
    pos: usize,
    value: &AbiValue,
    scalar: AbiScalar,
    shape: &AbiShape,
) -> Result<(), Mismatch> {
    match (scalar, value) {
        (AbiScalar::Bool, AbiValue::Bool(flag)) => {
            if let Some(slot) = out.get_mut(pos.saturating_add(31)) {
                *slot = u8::from(*flag);
            }
            Ok(())
        }
        (AbiScalar::Address, AbiValue::Address(address)) => {
            if let Some(slot) = out.get_mut(pos.saturating_add(12)..pos.saturating_add(WORD)) {
                slot.copy_from_slice(address.as_slice());
            }
            Ok(())
        }
        (AbiScalar::Uint(bits), AbiValue::Uint(word, _)) => {
            if word.bit_len() > usize::from(bits) {
                return Err(Mismatch::OutOfRange {
                    expected: type_name(shape),
                });
            }
            write_word_at(out, pos, &word.to_be_bytes::<WORD>());
            Ok(())
        }
        (AbiScalar::Int(bits), AbiValue::Int(word, _)) => {
            if !fits_signed(*word, bits) {
                return Err(Mismatch::OutOfRange {
                    expected: type_name(shape),
                });
            }
            write_word_at(out, pos, &word.into_raw().to_be_bytes::<WORD>());
            Ok(())
        }
        (AbiScalar::FixedBytes(len), AbiValue::FixedBytes(word, value_len)) => {
            if *value_len != len || !tail_is_zero(word, len) {
                return Err(Mismatch::OutOfRange {
                    expected: type_name(shape),
                });
            }
            write_word_at(out, pos, &word.0);
            Ok(())
        }
        _ => Err(Mismatch::Kind {
            expected: type_name(shape),
            found: value_kind(value),
        }),
    }
}

/// Precompiled flat ABI shape metadata eliminating redundant recursive `is_dynamic`,
/// `static_size`, and `head_size` traversals across array/tuple elements, plus a per-tuple
/// last-matched named-field permutation cache for `O(F)` verification across homogeneous arrays.
struct ShapePlan<'a> {
    nodes: SmallVec<[PlanNode<'a>; 16]>,
    children: SmallVec<[PlanChild<'a>; 16]>,
}

struct PlanNode<'a> {
    shape: &'a AbiShape,
    is_dynamic: bool,
    static_size: Option<usize>,
    kind: PlanKind,
}

#[derive(Clone, Copy)]
struct PlanChild<'a> {
    name: Option<&'a str>,
    node: usize,
}

const TUPLE_PERM_CACHE_SLOTS: usize = 4;
const EMPTY_PERM_CACHE: [usize; TUPLE_PERM_CACHE_SLOTS] = [usize::MAX; TUPLE_PERM_CACHE_SLOTS];

#[derive(Clone, Copy)]
enum PlanKind {
    Scalar(AbiScalar),
    Array {
        elem: usize,
    },
    FixedArray {
        elem: usize,
        len: u16,
    },
    Tuple {
        start: usize,
        len: usize,
        heads_len: Option<usize>,
        any_dynamic: bool,
        /// Ring of up to 4 start indices into a permutation pool (`usize::MAX` when empty).
        cached_perms: [usize; TUPLE_PERM_CACHE_SLOTS],
        cached_perm_next: u8,
    },
}

impl<'a> ShapePlan<'a> {
    fn compile_value(shape: &'a AbiShape) -> Result<(Self, usize), AbiShapeError> {
        let mut plan = Self {
            nodes: SmallVec::new(),
            children: SmallVec::new(),
        };
        let root_id = plan.compile_node(shape)?;
        Ok((plan, root_id))
    }

    fn compile_sequence(params: &'a [(Option<String>, AbiShape)]) -> Result<Self, AbiShapeError> {
        let mut plan = Self {
            nodes: SmallVec::new(),
            children: SmallVec::new(),
        };
        // Reserve node 0 as the root parameter sequence (which may be empty).
        plan.nodes.push(PlanNode {
            shape: &EMPTY_DUMMY_SHAPE,
            is_dynamic: false,
            static_size: Some(0),
            kind: PlanKind::Tuple {
                start: 0,
                len: 0,
                heads_len: Some(0),
                any_dynamic: false,
                cached_perms: EMPTY_PERM_CACHE,
                cached_perm_next: 0,
            },
        });
        let mut child_ids: SmallVec<[PlanChild<'a>; 16]> = SmallVec::with_capacity(params.len());
        let mut any_dynamic = false;
        let mut heads_len: Option<usize> = Some(0);
        for (name, param) in params {
            let child_node = plan.compile_node(param)?;
            let Some(node) = plan.nodes.get(child_node) else {
                continue;
            };
            if node.is_dynamic {
                any_dynamic = true;
                heads_len = heads_len.and_then(|h| h.checked_add(WORD));
            } else {
                heads_len = heads_len.and_then(|h| h.checked_add(node.static_size?));
            }
            child_ids.push(PlanChild {
                name: name.as_deref(),
                node: child_node,
            });
        }
        let start = plan.children.len();
        plan.children.extend(child_ids);
        if let Some(root) = plan.nodes.get_mut(0) {
            root.is_dynamic = any_dynamic;
            root.static_size = if any_dynamic { None } else { heads_len };
            root.kind = PlanKind::Tuple {
                start,
                len: params.len(),
                heads_len,
                any_dynamic,
                cached_perms: EMPTY_PERM_CACHE,
                cached_perm_next: 0,
            };
        }
        Ok(plan)
    }

    fn compile_node(&mut self, shape: &'a AbiShape) -> Result<usize, AbiShapeError> {
        match shape {
            AbiShape::Scalar(scalar) => {
                validate_shape(shape)?;
                let dyn_scalar = matches!(scalar, AbiScalar::Bytes | AbiScalar::String);
                let idx = self.nodes.len();
                self.nodes.push(PlanNode {
                    shape,
                    is_dynamic: dyn_scalar,
                    static_size: (!dyn_scalar).then_some(WORD),
                    kind: PlanKind::Scalar(*scalar),
                });
                Ok(idx)
            }
            AbiShape::Array(element) => {
                let elem = self.compile_node(element)?;
                let idx = self.nodes.len();
                self.nodes.push(PlanNode {
                    shape,
                    is_dynamic: true,
                    static_size: None,
                    kind: PlanKind::Array { elem },
                });
                Ok(idx)
            }
            AbiShape::FixedArray(element, len) => {
                if *len == 0 {
                    return Err(AbiShapeError::InvalidShape(ShapeDefect::ZeroLengthArray));
                }
                let elem = self.compile_node(element)?;
                let (elem_dyn, elem_static) = self
                    .nodes
                    .get(elem)
                    .map_or((true, None), |n| (n.is_dynamic, n.static_size));
                let static_size = if elem_dyn {
                    None
                } else {
                    elem_static.and_then(|s| s.checked_mul(usize::from(*len)))
                };
                let idx = self.nodes.len();
                self.nodes.push(PlanNode {
                    shape,
                    is_dynamic: elem_dyn,
                    static_size,
                    kind: PlanKind::FixedArray { elem, len: *len },
                });
                Ok(idx)
            }
            AbiShape::Tuple(components) => {
                if components.is_empty() {
                    return Err(AbiShapeError::InvalidShape(ShapeDefect::EmptyTuple));
                }
                self.compile_tuple_node(shape, components)
            }
        }
    }

    fn compile_tuple_node(
        &mut self,
        shape: &'a AbiShape,
        components: &'a [(Option<String>, AbiShape)],
    ) -> Result<usize, AbiShapeError> {
        let idx = self.nodes.len();
        self.nodes.push(PlanNode {
            shape,
            is_dynamic: false,
            static_size: None,
            kind: PlanKind::Tuple {
                start: 0,
                len: 0,
                heads_len: None,
                any_dynamic: false,
                cached_perms: EMPTY_PERM_CACHE,
                cached_perm_next: 0,
            },
        });
        let mut child_ids: SmallVec<[PlanChild<'a>; 16]> =
            SmallVec::with_capacity(components.len());
        let mut any_dynamic = false;
        let mut heads_len: Option<usize> = Some(0);
        for (name, component) in components {
            let child_node = self.compile_node(component)?;
            let Some(node) = self.nodes.get(child_node) else {
                continue;
            };
            if node.is_dynamic {
                any_dynamic = true;
                heads_len = heads_len.and_then(|h| h.checked_add(WORD));
            } else {
                heads_len = heads_len.and_then(|h| h.checked_add(node.static_size?));
            }
            child_ids.push(PlanChild {
                name: name.as_deref(),
                node: child_node,
            });
        }
        let start = self.children.len();
        self.children.extend(child_ids);
        if let Some(slot) = self.nodes.get_mut(idx) {
            slot.is_dynamic = any_dynamic;
            slot.static_size = if any_dynamic { None } else { heads_len };
            slot.kind = PlanKind::Tuple {
                start,
                len: components.len(),
                heads_len,
                any_dynamic,
                cached_perms: EMPTY_PERM_CACHE,
                cached_perm_next: 0,
            };
        }
        Ok(idx)
    }

    #[inline]
    fn node(&self, id: usize) -> Option<&PlanNode<'a>> {
        self.nodes.get(id)
    }

    #[inline]
    fn children_slice(&self, start: usize, len: usize) -> &[PlanChild<'a>] {
        self.children
            .get(start..start.saturating_add(len))
            .unwrap_or(&[])
    }

    #[inline]
    fn record_cached_tuple_perm(&mut self, node_id: usize, perm_start: usize) {
        if let Some(PlanNode {
            kind:
                PlanKind::Tuple {
                    cached_perms,
                    cached_perm_next,
                    ..
                },
            ..
        }) = self.nodes.get_mut(node_id)
        {
            let slot_idx = usize::from(*cached_perm_next) & 3;
            if let Some(slot) = cached_perms.get_mut(slot_idx) {
                *slot = perm_start;
            }
            *cached_perm_next = cached_perm_next.wrapping_add(1) & 3;
        }
    }

    fn clear_cached_perms(&mut self) {
        for node in &mut self.nodes {
            if let PlanKind::Tuple {
                cached_perms,
                cached_perm_next,
                ..
            } = &mut node.kind
            {
                *cached_perms = EMPTY_PERM_CACHE;
                *cached_perm_next = 0;
            }
        }
    }
}

/// Verifies whether `fields` matches one of up to 4 cached bijections for this tuple shape.
/// Because every cached bijection proved all component names are `Some` and pairwise distinct,
/// matching every `fields[perm[pos]].name == children[pos].name` proves no missing, unnamed,
/// duplicate, or extra fields exist in O(F) with zero allocations.
#[inline]
fn find_cached_tuple_perm(
    cached_perms: [usize; TUPLE_PERM_CACHE_SLOTS],
    len: usize,
    children: &[PlanChild<'_>],
    fields: &[(Option<String>, AbiValue)],
    perm_pool: &[usize],
) -> Option<usize> {
    if fields.len() != len {
        return None;
    }
    for perm_start in cached_perms {
        if perm_start == usize::MAX {
            break;
        }
        if perm_pool
            .get(perm_start..perm_start.saturating_add(len))
            .is_some_and(|perm| {
                perm.iter().zip(children).all(|(&f_idx, child)| {
                    fields.get(f_idx).and_then(|(n, _)| n.as_deref()) == child.name
                })
            })
        {
            return Some(perm_start);
        }
    }
    None
}

static EMPTY_DUMMY_SHAPE: AbiShape = AbiShape::Tuple(Vec::new());

const POSITIONAL_ORDER: usize = usize::MAX;
const PENDING_ORDER: usize = usize::MAX.saturating_sub(1);

/// Run-length encoded log of tuple field orderings captured during Pass 1 (`measure`) so Pass 2
/// (`write`) performs zero field-name comparisons, zero `BTreeMap`s, and zero heap allocations
/// for homogeneous tuple arrays.
#[derive(Default)]
struct TupleOrderLog {
    /// Run-length encoded `(perm_start, repeat_count)` where `POSITIONAL_ORDER` means positional.
    runs: SmallVec<[(usize, usize); 8]>,
    /// Append-only pool of unique named-field permutations shared by `runs` and `cached_perm_start`.
    indices: SmallVec<[usize; 32]>,
}

impl TupleOrderLog {
    #[inline]
    fn push_run(&mut self, perm_start: usize) {
        if let Some((last_perm, count)) = self.runs.last_mut()
            && *last_perm == perm_start
        {
            *count = count.saturating_add(1);
        } else {
            self.runs.push((perm_start, 1));
        }
    }

    #[inline]
    fn reserve_fresh(&mut self) -> usize {
        let idx = self.runs.len();
        self.runs.push((PENDING_ORDER, 1));
        idx
    }

    #[inline]
    fn patch_reserved(&mut self, run_idx: usize, perm_start: usize) {
        if let Some((slot, _)) = self.runs.get_mut(run_idx) {
            *slot = perm_start;
        }
    }
}

struct OrderCursor<'a> {
    log: &'a TupleOrderLog,
    run_idx: usize,
    remaining: usize,
    current_perm: usize,
}

impl<'a> OrderCursor<'a> {
    const fn new(log: &'a TupleOrderLog) -> Self {
        Self {
            log,
            run_idx: 0,
            remaining: 0,
            current_perm: POSITIONAL_ORDER,
        }
    }

    #[inline]
    fn next_tuple_order(&mut self, len: usize) -> Option<&'a [usize]> {
        if self.remaining == 0 {
            let &(perm, count) = self.log.runs.get(self.run_idx)?;
            self.run_idx = self.run_idx.saturating_add(1);
            self.current_perm = perm;
            self.remaining = count;
        }
        self.remaining = self.remaining.saturating_sub(1);
        if self.current_perm == POSITIONAL_ORDER {
            None
        } else {
            self.log
                .indices
                .get(self.current_perm..self.current_perm.saturating_add(len))
        }
    }
}

/// Deterministic 32-bit FNV-1a hash for named-tuple field matching.
#[inline]
fn fnv1a_str32(text: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &byte in text.as_bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Static-dispatch lookup interface for named tuple fields (zero `dyn`).
trait FieldLookup<'v>: Sized {
    fn take(&mut self, name: &str) -> Option<(usize, &'v AbiValue)>;
    fn first_extra(self) -> Option<&'v str>;
}

/// Stack-resident open-addressed lookup table for named tuples with `<= 32` fields (zero heap
/// allocations).
struct StackFieldLookup<'v> {
    table: [u8; 64],
    hashes: [u32; 32],
    used_mask: u32,
    fields: &'v [(Option<String>, AbiValue)],
}

impl<'v> StackFieldLookup<'v> {
    fn build(fields: &'v [(Option<String>, AbiValue)]) -> Result<Self, Mismatch> {
        let mut table = [u8::MAX; 64];
        let mut hashes = [0_u32; 32];
        for (idx, (name, _)) in fields.iter().enumerate() {
            let Some(name) = name.as_deref() else {
                return Err(Mismatch::MixedFields);
            };
            let hash = fnv1a_str32(name);
            let mut slot = usize::try_from(hash & 63).unwrap_or(0);
            loop {
                let entry = table.get(slot).copied().unwrap_or(u8::MAX);
                if entry == u8::MAX {
                    if let Some(cell) = table.get_mut(slot) {
                        *cell = u8::try_from(idx).unwrap_or(u8::MAX);
                    }
                    if let Some(h_slot) = hashes.get_mut(idx) {
                        *h_slot = hash;
                    }
                    break;
                }
                let existing = usize::from(entry);
                if hashes.get(existing).copied() == Some(hash)
                    && fields.get(existing).and_then(|(n, _)| n.as_deref()) == Some(name)
                {
                    return Err(Mismatch::MixedFields);
                }
                slot = slot.wrapping_add(1) & 63;
            }
        }
        Ok(Self {
            table,
            hashes,
            used_mask: 0,
            fields,
        })
    }
}

impl<'v> FieldLookup<'v> for StackFieldLookup<'v> {
    fn take(&mut self, name: &str) -> Option<(usize, &'v AbiValue)> {
        let hash = fnv1a_str32(name);
        let mut slot = usize::try_from(hash & 63).unwrap_or(0);
        loop {
            let entry = self.table.get(slot).copied().unwrap_or(u8::MAX);
            if entry == u8::MAX {
                return None;
            }
            let idx = usize::from(entry);
            if self.hashes.get(idx).copied() == Some(hash)
                && let Some((Some(existing_name), value)) = self.fields.get(idx)
                && existing_name.as_str() == name
            {
                let shift = u32::try_from(idx).ok()?;
                let bit = 1_u32.checked_shl(shift)?;
                if (self.used_mask & bit) != 0 {
                    return None;
                }
                self.used_mask |= bit;
                return Some((idx, value));
            }
            slot = slot.wrapping_add(1) & 63;
        }
    }

    fn first_extra(self) -> Option<&'v str> {
        if usize::try_from(self.used_mask.count_ones()).ok() == Some(self.fields.len()) {
            return None;
        }
        let mut smallest: Option<&'v str> = None;
        for (idx, (name, _)) in self.fields.iter().enumerate() {
            let Some(shift) = u32::try_from(idx).ok() else {
                continue;
            };
            let bit = 1_u32.checked_shl(shift).unwrap_or(0);
            if (self.used_mask & bit) == 0
                && let Some(text) = name.as_deref()
                && smallest.is_none_or(|prev| text < prev)
            {
                smallest = Some(text);
            }
        }
        smallest
    }
}

/// High bit marking a bucket in `HeapFieldLookup` as already matched by a component.
const HEAP_LOOKUP_USED_BIT: u32 = 1_u32 << 31;
/// Mask for the 1-based field index stored in the lower 31 bits of a `HeapFieldLookup` bucket.
const HEAP_LOOKUP_IDX_MASK: u32 = !HEAP_LOOKUP_USED_BIT;

/// Flat single-allocation open-addressed lookup table for wide named tuples with `> 32` fields.
///
/// Each bucket stores `(hash, tag)` where `tag == 0` is empty, `tag & HEAP_LOOKUP_USED_BIT`
/// records consumption, and `(tag & HEAP_LOOKUP_IDX_MASK) - 1` indexes `fields`.
struct HeapFieldLookup<'v> {
    table: Vec<(u32, u32)>,
    mask: usize,
    used_count: usize,
    fields: &'v [(Option<String>, AbiValue)],
}

impl<'v> HeapFieldLookup<'v> {
    fn build(fields: &'v [(Option<String>, AbiValue)]) -> Result<Self, Mismatch> {
        let cap = fields.len().saturating_mul(2).next_power_of_two().max(128);
        let mask = cap.saturating_sub(1);
        let mut table = vec![(0_u32, 0_u32); cap];
        for (idx, (name, _)) in fields.iter().enumerate() {
            let Some(name) = name.as_deref() else {
                return Err(Mismatch::MixedFields);
            };
            let idx_plus_1 = idx
                .checked_add(1)
                .and_then(|v| u32::try_from(v).ok())
                .filter(|&v| v < HEAP_LOOKUP_USED_BIT)
                .ok_or(Mismatch::MixedFields)?;
            let hash = fnv1a_str32(name);
            let mut slot = usize::try_from(hash).unwrap_or(0) & mask;
            loop {
                let (existing_hash, tag) = table.get(slot).copied().unwrap_or((0, 0));
                if tag == 0 {
                    if let Some(cell) = table.get_mut(slot) {
                        *cell = (hash, idx_plus_1);
                    }
                    break;
                }
                if existing_hash == hash {
                    let existing = usize::try_from(tag.saturating_sub(1)).unwrap_or(usize::MAX);
                    if fields.get(existing).and_then(|(n, _)| n.as_deref()) == Some(name) {
                        return Err(Mismatch::MixedFields);
                    }
                }
                slot = slot.wrapping_add(1) & mask;
            }
        }
        Ok(Self {
            table,
            mask,
            used_count: 0,
            fields,
        })
    }
}

impl<'v> FieldLookup<'v> for HeapFieldLookup<'v> {
    fn take(&mut self, name: &str) -> Option<(usize, &'v AbiValue)> {
        let hash = fnv1a_str32(name);
        let mut slot = usize::try_from(hash).unwrap_or(0) & self.mask;
        loop {
            let (existing_hash, tag) = self.table.get(slot).copied().unwrap_or((0, 0));
            if tag == 0 {
                return None;
            }
            if existing_hash == hash {
                let idx = usize::try_from((tag & HEAP_LOOKUP_IDX_MASK).saturating_sub(1)).ok()?;
                if let Some((Some(existing_name), value)) = self.fields.get(idx)
                    && existing_name.as_str() == name
                {
                    if (tag & HEAP_LOOKUP_USED_BIT) != 0 {
                        return None;
                    }
                    if let Some(cell) = self.table.get_mut(slot) {
                        cell.1 |= HEAP_LOOKUP_USED_BIT;
                    }
                    self.used_count = self.used_count.saturating_add(1);
                    return Some((idx, value));
                }
            }
            slot = slot.wrapping_add(1) & self.mask;
        }
    }

    fn first_extra(self) -> Option<&'v str> {
        if self.used_count == self.fields.len() {
            return None;
        }
        let mut smallest: Option<&'v str> = None;
        for &(_, tag) in &self.table {
            if tag != 0 && (tag & HEAP_LOOKUP_USED_BIT) == 0 {
                let idx = usize::try_from(tag.saturating_sub(1)).unwrap_or(usize::MAX);
                if let Some(text) = self.fields.get(idx).and_then(|(n, _)| n.as_deref())
                    && smallest.is_none_or(|prev| text < prev)
                {
                    smallest = Some(text);
                }
            }
        }
        smallest
    }
}

#[derive(Clone, Copy)]
struct TupleSpan {
    start: usize,
    len: usize,
    heads_len: usize,
}

/// Encodes values against shapes, tracking the argument path for diagnostics with borrowed steps.
#[derive(Debug, Default)]
struct Encoder<'a> {
    path: SmallVec<[PathStep<'a>; 4]>,
}

/// One step of an argument path in a diagnostic.
#[derive(Clone, Copy, Debug)]
enum PathStep<'a> {
    Field(&'a str),
    Index(usize),
}

impl<'a> Encoder<'a> {
    fn enter<T>(
        &mut self,
        name: Option<&'a str>,
        position: usize,
        f: impl FnOnce(&mut Self) -> Result<T, AbiShapeError>,
    ) -> Result<T, AbiShapeError> {
        self.path
            .push(name.map_or(PathStep::Index(position), PathStep::Field));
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
                    let _ = write!(out, "[{index}]");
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

    fn measure_plan_sequence(
        &mut self,
        plan: &mut ShapePlan<'a>,
        root_id: usize,
        args: &[AbiValue],
        orders: &mut TupleOrderLog,
    ) -> Result<(usize, bool), AbiShapeError> {
        let (start, len, any_dynamic) = match plan.node(root_id).map(|n| &n.kind) {
            Some(PlanKind::Tuple {
                start,
                len,
                any_dynamic,
                ..
            }) => (*start, *len, *any_dynamic),
            _ => return Ok((0, false)),
        };
        let mut total = 0_usize;
        for pos in 0..len {
            let Some(&child) = plan.children.get(start.saturating_add(pos)) else {
                continue;
            };
            let Some(arg) = args.get(pos) else {
                continue;
            };
            let child_shape = plan
                .node(child.node)
                .map_or(&EMPTY_DUMMY_SHAPE, |n| n.shape);
            let (item_bytes, child_dyn) = self.measure_plan_child(plan, child, pos, arg, orders)?;
            let slot_bytes = if child_dyn {
                WORD.checked_add(item_bytes)
            } else {
                Some(item_bytes)
            };
            total = slot_bytes
                .and_then(|bytes| total.checked_add(bytes))
                .ok_or_else(|| self.out_of_range(child_shape))?;
        }
        Ok((total, any_dynamic))
    }

    #[inline]
    fn measure_plan_child(
        &mut self,
        plan: &mut ShapePlan<'a>,
        child: PlanChild<'a>,
        pos: usize,
        value: &AbiValue,
        orders: &mut TupleOrderLog,
    ) -> Result<(usize, bool), AbiShapeError> {
        if let Some(node) = plan.node(child.node)
            && let PlanKind::Scalar(scalar) = node.kind
            && let Some(bytes) = measure_scalar_fast(value, scalar)
        {
            return Ok((bytes, node.is_dynamic));
        }
        self.measure_plan_child_slow(plan, child, pos, value, orders)
    }

    fn measure_plan_child_slow(
        &mut self,
        plan: &mut ShapePlan<'a>,
        child: PlanChild<'a>,
        pos: usize,
        value: &AbiValue,
        orders: &mut TupleOrderLog,
    ) -> Result<(usize, bool), AbiShapeError> {
        let child_dyn = plan.node(child.node).is_some_and(|n| n.is_dynamic);
        let item_bytes = self.enter(child.name, pos, |encoder| {
            encoder.measure_plan_value(plan, child.node, value, orders)
        })?;
        Ok((item_bytes, child_dyn))
    }

    fn measure_plan_value(
        &mut self,
        plan: &mut ShapePlan<'a>,
        node_id: usize,
        value: &AbiValue,
        orders: &mut TupleOrderLog,
    ) -> Result<usize, AbiShapeError> {
        let Some(node) = plan.node(node_id) else {
            return Ok(0);
        };
        let shape = node.shape;
        match node.kind {
            PlanKind::Scalar(scalar) => self.measure_scalar(value, scalar, shape),
            PlanKind::Array { elem } => {
                let AbiValue::Array(items) = value else {
                    return Err(self.kind(value, shape));
                };
                let body = self.measure_plan_array_items(plan, elem, items, orders)?;
                WORD.checked_add(body)
                    .ok_or_else(|| self.out_of_range(shape))
            }
            PlanKind::FixedArray { elem, len } => {
                let AbiValue::Array(items) = value else {
                    return Err(self.kind(value, shape));
                };
                if items.len() != usize::from(len) {
                    return Err(self.mismatch(Mismatch::Length {
                        expected: usize::from(len),
                        found: items.len(),
                    }));
                }
                self.measure_plan_array_items(plan, elem, items, orders)
            }
            PlanKind::Tuple { .. } => {
                let AbiValue::Tuple(fields) = value else {
                    return Err(self.kind(value, shape));
                };
                self.measure_plan_tuple(plan, node_id, fields, orders)
            }
        }
    }

    fn measure_plan_array_items(
        &mut self,
        plan: &mut ShapePlan<'a>,
        elem_id: usize,
        items: &[AbiValue],
        orders: &mut TupleOrderLog,
    ) -> Result<usize, AbiShapeError> {
        let (elem_dynamic, elem_shape, elem_scalar) =
            plan.node(elem_id)
                .map_or((false, &EMPTY_DUMMY_SHAPE, None), |n| {
                    let sc = match n.kind {
                        PlanKind::Scalar(s) => Some(s),
                        _ => None,
                    };
                    (n.is_dynamic, n.shape, sc)
                });
        let mut total = 0_usize;
        if let Some(scalar) = elem_scalar {
            for (index, item) in items.iter().enumerate() {
                let item_bytes = match measure_scalar_fast(item, scalar) {
                    Some(bytes) => bytes,
                    None => self.enter(None, index, |encoder| {
                        encoder.measure_scalar(item, scalar, elem_shape)
                    })?,
                };
                let slot_bytes = if elem_dynamic {
                    WORD.checked_add(item_bytes)
                } else {
                    Some(item_bytes)
                };
                total = slot_bytes
                    .and_then(|bytes| total.checked_add(bytes))
                    .ok_or_else(|| self.out_of_range(elem_shape))?;
            }
            return Ok(total);
        }
        for (index, item) in items.iter().enumerate() {
            let item_bytes = self.enter(None, index, |encoder| {
                encoder.measure_plan_value(plan, elem_id, item, orders)
            })?;
            let slot_bytes = if elem_dynamic {
                WORD.checked_add(item_bytes)
            } else {
                Some(item_bytes)
            };
            total = slot_bytes
                .and_then(|bytes| total.checked_add(bytes))
                .ok_or_else(|| self.out_of_range(elem_shape))?;
        }
        Ok(total)
    }

    fn measure_plan_tuple(
        &mut self,
        plan: &mut ShapePlan<'a>,
        node_id: usize,
        fields: &[(Option<String>, AbiValue)],
        orders: &mut TupleOrderLog,
    ) -> Result<usize, AbiShapeError> {
        let Some(node) = plan.node(node_id) else {
            return Ok(0);
        };
        let tuple_shape = node.shape;
        let PlanKind::Tuple {
            start,
            len,
            cached_perms,
            ..
        } = node.kind
        else {
            return Ok(0);
        };
        let children = plan.children_slice(start, len);
        let positional = fields.iter().all(|(name, _)| name.is_none())
            || (fields.len() == children.len()
                && fields
                    .iter()
                    .zip(children)
                    .all(|((fname, _), child)| fname.as_deref() == child.name));
        if positional {
            return self.measure_plan_tuple_positional(
                plan,
                start,
                len,
                fields,
                tuple_shape,
                orders,
            );
        }

        if let Some(perm_start) =
            find_cached_tuple_perm(cached_perms, len, children, fields, &orders.indices)
        {
            return self.measure_plan_tuple_cached(plan, node_id, perm_start, fields, orders);
        }

        if fields.len() <= 32 {
            let lookup = StackFieldLookup::build(fields).map_err(|p| self.mismatch(p))?;
            self.measure_plan_tuple_named(plan, node_id, lookup, orders)
        } else {
            let lookup = HeapFieldLookup::build(fields).map_err(|p| self.mismatch(p))?;
            self.measure_plan_tuple_named(plan, node_id, lookup, orders)
        }
    }

    fn measure_plan_tuple_positional(
        &mut self,
        plan: &mut ShapePlan<'a>,
        start: usize,
        len: usize,
        fields: &[(Option<String>, AbiValue)],
        tuple_shape: &AbiShape,
        orders: &mut TupleOrderLog,
    ) -> Result<usize, AbiShapeError> {
        if fields.len() != len {
            return Err(self.mismatch(Mismatch::Length {
                expected: len,
                found: fields.len(),
            }));
        }
        orders.push_run(POSITIONAL_ORDER);
        let mut total = 0_usize;
        for pos in 0..len {
            let Some(&child) = plan.children.get(start.saturating_add(pos)) else {
                continue;
            };
            let Some((_, field)) = fields.get(pos) else {
                continue;
            };
            let (item_bytes, child_dyn) =
                self.measure_plan_child(plan, child, pos, field, orders)?;
            let slot_bytes = if child_dyn {
                WORD.checked_add(item_bytes)
            } else {
                Some(item_bytes)
            };
            total = slot_bytes
                .and_then(|bytes| total.checked_add(bytes))
                .ok_or_else(|| self.out_of_range(tuple_shape))?;
        }
        Ok(total)
    }

    fn measure_plan_tuple_cached(
        &mut self,
        plan: &mut ShapePlan<'a>,
        node_id: usize,
        perm_start: usize,
        fields: &[(Option<String>, AbiValue)],
        orders: &mut TupleOrderLog,
    ) -> Result<usize, AbiShapeError> {
        let Some(node) = plan.node(node_id) else {
            return Ok(0);
        };
        let tuple_shape = node.shape;
        let PlanKind::Tuple { start, len, .. } = node.kind else {
            return Ok(0);
        };
        orders.push_run(perm_start);
        let mut total = 0_usize;
        for pos in 0..len {
            let Some(&child) = plan.children.get(start.saturating_add(pos)) else {
                continue;
            };
            // `orders.indices` is append-only, so `perm_start + pos` stays stable even when
            // nested tuple children append new permutations.
            let Some(&f_idx) = orders.indices.get(perm_start.saturating_add(pos)) else {
                continue;
            };
            let Some((_, field)) = fields.get(f_idx) else {
                continue;
            };
            let (item_bytes, child_dyn) =
                self.measure_plan_child(plan, child, pos, field, orders)?;
            let slot_bytes = if child_dyn {
                WORD.checked_add(item_bytes)
            } else {
                Some(item_bytes)
            };
            total = slot_bytes
                .and_then(|bytes| total.checked_add(bytes))
                .ok_or_else(|| self.out_of_range(tuple_shape))?;
        }
        Ok(total)
    }

    fn measure_plan_tuple_named<'v, L: FieldLookup<'v>>(
        &mut self,
        plan: &mut ShapePlan<'a>,
        node_id: usize,
        mut lookup: L,
        orders: &mut TupleOrderLog,
    ) -> Result<usize, AbiShapeError> {
        let Some(node) = plan.node(node_id) else {
            return Ok(0);
        };
        let tuple_shape = node.shape;
        let PlanKind::Tuple { start, len, .. } = node.kind else {
            return Ok(0);
        };
        let order_run_idx = orders.reserve_fresh();
        let mut matched_indices: SmallVec<[usize; 32]> = SmallVec::with_capacity(len);
        let mut total = 0_usize;
        for pos in 0..len {
            let Some(&child) = plan.children.get(start.saturating_add(pos)) else {
                continue;
            };
            let Some(name) = child.name else {
                return Err(self.mismatch(Mismatch::UnnamedComponent(pos)));
            };
            let (f_idx, field) = lookup
                .take(name)
                .ok_or_else(|| self.mismatch(Mismatch::MissingField(String::from(name))))?;
            matched_indices.push(f_idx);
            let (item_bytes, child_dyn) =
                self.measure_plan_child(plan, child, pos, field, orders)?;
            let slot_bytes = if child_dyn {
                WORD.checked_add(item_bytes)
            } else {
                Some(item_bytes)
            };
            total = slot_bytes
                .and_then(|bytes| total.checked_add(bytes))
                .ok_or_else(|| self.out_of_range(tuple_shape))?;
        }
        if let Some(extra) = lookup.first_extra() {
            return Err(self.mismatch(Mismatch::ExtraField(String::from(extra))));
        }
        let order_start = orders.indices.len();
        orders.indices.extend_from_slice(&matched_indices);
        orders.patch_reserved(order_run_idx, order_start);
        // Record this verified bijection in `plan` so subsequent elements of `tuple[]` verify in O(F).
        if matched_indices.len() == len {
            plan.record_cached_tuple_perm(node_id, order_start);
        }
        Ok(total)
    }

    fn measure_scalar(
        &self,
        value: &AbiValue,
        scalar: AbiScalar,
        shape: &AbiShape,
    ) -> Result<usize, AbiShapeError> {
        match (scalar, value) {
            (AbiScalar::Bool, AbiValue::Bool(_)) | (AbiScalar::Address, AbiValue::Address(_)) => {
                Ok(WORD)
            }
            (AbiScalar::Uint(bits), AbiValue::Uint(word, _)) => {
                if word.bit_len() > usize::from(bits) {
                    return Err(self.out_of_range(shape));
                }
                Ok(WORD)
            }
            (AbiScalar::Int(bits), AbiValue::Int(word, _)) => {
                if !fits_signed(*word, bits) {
                    return Err(self.out_of_range(shape));
                }
                Ok(WORD)
            }
            (AbiScalar::FixedBytes(len), AbiValue::FixedBytes(word, value_len)) => {
                if *value_len != len || !tail_is_zero(word, len) {
                    return Err(self.out_of_range(shape));
                }
                Ok(WORD)
            }
            (AbiScalar::Bytes, AbiValue::Bytes(raw)) => {
                padded_bytes_size(raw.len()).ok_or_else(|| self.out_of_range(shape))
            }
            (AbiScalar::String, AbiValue::Text(text)) => {
                padded_bytes_size(text.len()).ok_or_else(|| self.out_of_range(shape))
            }
            _ => Err(self.kind(value, shape)),
        }
    }

    #[cfg(test)]
    fn value(
        &mut self,
        value: &AbiValue,
        shape: &'a AbiShape,
    ) -> Result<DynSolValue, AbiShapeError> {
        let (mut plan, root_id) = ShapePlan::compile_value(shape)?;
        let mut perm_pool: SmallVec<[usize; 64]> = SmallVec::new();
        self.encode_plan_value(&mut plan, root_id, value, &mut perm_pool)
    }

    fn encode_scalar_array(
        &mut self,
        items: &[AbiValue],
        scalar: AbiScalar,
        elem_shape: &'a AbiShape,
    ) -> Result<Vec<DynSolValue>, AbiShapeError> {
        let mut out = Vec::with_capacity(items.len());
        match scalar {
            AbiScalar::Uint(bits) => {
                let max_bits = usize::from(bits);
                for (index, item) in items.iter().enumerate() {
                    if let AbiValue::Uint(word, _) = item
                        && (bits == MAX_INT_BITS || word.bit_len() <= max_bits)
                    {
                        out.push(DynSolValue::Uint(*word, max_bits));
                    } else {
                        return Err(self
                            .enter(None, index, |enc| enc.scalar(item, scalar, elem_shape))
                            .err()
                            .unwrap_or_else(|| self.kind(item, elem_shape)));
                    }
                }
            }
            AbiScalar::Address => {
                for (index, item) in items.iter().enumerate() {
                    if let AbiValue::Address(addr) = item {
                        out.push(DynSolValue::Address(*addr));
                    } else {
                        return Err(self
                            .enter(None, index, |enc| enc.scalar(item, scalar, elem_shape))
                            .err()
                            .unwrap_or_else(|| self.kind(item, elem_shape)));
                    }
                }
            }
            _ => {
                for (index, item) in items.iter().enumerate() {
                    if let Some(encoded) = encode_scalar_fast(item, scalar) {
                        out.push(encoded);
                    } else {
                        out.push(
                            self.enter(None, index, |enc| enc.scalar(item, scalar, elem_shape))?,
                        );
                    }
                }
            }
        }
        Ok(out)
    }

    #[cold]
    #[inline(never)]
    fn encode_plan_child_slow(
        &mut self,
        plan: &mut ShapePlan<'a>,
        child: PlanChild<'a>,
        pos: usize,
        value: &AbiValue,
        perm_pool: &mut SmallVec<[usize; 64]>,
    ) -> Result<DynSolValue, AbiShapeError> {
        self.enter(child.name, pos, |encoder| {
            encoder.encode_plan_value(plan, child.node, value, perm_pool)
        })
    }

    #[inline]
    fn encode_plan_child(
        &mut self,
        plan: &mut ShapePlan<'a>,
        child: PlanChild<'a>,
        pos: usize,
        value: &AbiValue,
        perm_pool: &mut SmallVec<[usize; 64]>,
    ) -> Result<DynSolValue, AbiShapeError> {
        if let Some(node) = plan.node(child.node)
            && let PlanKind::Scalar(scalar) = node.kind
            && let Some(encoded) = encode_scalar_fast(value, scalar)
        {
            return Ok(encoded);
        }
        self.encode_plan_child_slow(plan, child, pos, value, perm_pool)
    }

    fn encode_plan_value(
        &mut self,
        plan: &mut ShapePlan<'a>,
        node_id: usize,
        value: &AbiValue,
        perm_pool: &mut SmallVec<[usize; 64]>,
    ) -> Result<DynSolValue, AbiShapeError> {
        let Some(node) = plan.node(node_id) else {
            return Ok(DynSolValue::Tuple(Vec::new()));
        };
        let shape = node.shape;
        match node.kind {
            PlanKind::Scalar(scalar) => {
                if let Some(encoded) = encode_scalar_fast(value, scalar) {
                    return Ok(encoded);
                }
                self.scalar(value, scalar, shape)
            }
            PlanKind::Array { elem } => {
                let AbiValue::Array(items) = value else {
                    return Err(self.kind(value, shape));
                };
                self.encode_plan_array_items(plan, elem, items, perm_pool)
                    .map(DynSolValue::Array)
            }
            PlanKind::FixedArray { elem, len } => {
                let AbiValue::Array(items) = value else {
                    return Err(self.kind(value, shape));
                };
                if items.len() != usize::from(len) {
                    return Err(self.mismatch(Mismatch::Length {
                        expected: usize::from(len),
                        found: items.len(),
                    }));
                }
                self.encode_plan_array_items(plan, elem, items, perm_pool)
                    .map(DynSolValue::FixedArray)
            }
            PlanKind::Tuple { .. } => {
                let AbiValue::Tuple(fields) = value else {
                    return Err(self.kind(value, shape));
                };
                self.encode_plan_tuple(plan, node_id, fields, perm_pool)
                    .map(DynSolValue::Tuple)
            }
        }
    }

    fn encode_plan_array_items(
        &mut self,
        plan: &mut ShapePlan<'a>,
        elem_id: usize,
        items: &[AbiValue],
        perm_pool: &mut SmallVec<[usize; 64]>,
    ) -> Result<Vec<DynSolValue>, AbiShapeError> {
        if let Some(elem_node) = plan.node(elem_id)
            && let PlanKind::Scalar(scalar) = elem_node.kind
        {
            return self.encode_scalar_array(items, scalar, elem_node.shape);
        }
        let mut out = Vec::with_capacity(items.len());
        for (index, item) in items.iter().enumerate() {
            out.push(self.enter(None, index, |encoder| {
                encoder.encode_plan_value(plan, elem_id, item, perm_pool)
            })?);
        }
        Ok(out)
    }

    fn encode_plan_tuple(
        &mut self,
        plan: &mut ShapePlan<'a>,
        node_id: usize,
        fields: &[(Option<String>, AbiValue)],
        perm_pool: &mut SmallVec<[usize; 64]>,
    ) -> Result<Vec<DynSolValue>, AbiShapeError> {
        let Some(PlanKind::Tuple {
            start,
            len,
            cached_perms,
            ..
        }) = plan.node(node_id).map(|n| n.kind)
        else {
            return Ok(Vec::new());
        };
        let children = plan.children_slice(start, len);
        let positional = fields.iter().all(|(name, _)| name.is_none())
            || (fields.len() == children.len()
                && fields
                    .iter()
                    .zip(children)
                    .all(|((fname, _), child)| fname.as_deref() == child.name));
        if positional {
            if fields.len() != len {
                return Err(self.mismatch(Mismatch::Length {
                    expected: len,
                    found: fields.len(),
                }));
            }
            let mut values = Vec::with_capacity(len);
            for pos in 0..len {
                let Some(&child) = plan.children.get(start.saturating_add(pos)) else {
                    continue;
                };
                let Some((_, field)) = fields.get(pos) else {
                    continue;
                };
                values.push(self.encode_plan_child(plan, child, pos, field, perm_pool)?);
            }
            return Ok(values);
        }

        if let Some(perm_start) =
            find_cached_tuple_perm(cached_perms, len, children, fields, perm_pool)
        {
            let mut values = Vec::with_capacity(len);
            for pos in 0..len {
                let Some(&child) = plan.children.get(start.saturating_add(pos)) else {
                    continue;
                };
                let Some(&f_idx) = perm_pool.get(perm_start.saturating_add(pos)) else {
                    continue;
                };
                let Some((_, field)) = fields.get(f_idx) else {
                    continue;
                };
                values.push(self.encode_plan_child(plan, child, pos, field, perm_pool)?);
            }
            return Ok(values);
        }

        if fields.len() <= 32 {
            let lookup = StackFieldLookup::build(fields).map_err(|p| self.mismatch(p))?;
            self.encode_plan_tuple_named(plan, node_id, lookup, perm_pool)
        } else {
            let lookup = HeapFieldLookup::build(fields).map_err(|p| self.mismatch(p))?;
            self.encode_plan_tuple_named(plan, node_id, lookup, perm_pool)
        }
    }

    fn encode_plan_tuple_named<'v, L: FieldLookup<'v>>(
        &mut self,
        plan: &mut ShapePlan<'a>,
        node_id: usize,
        mut lookup: L,
        perm_pool: &mut SmallVec<[usize; 64]>,
    ) -> Result<Vec<DynSolValue>, AbiShapeError> {
        let Some(PlanKind::Tuple { start, len, .. }) = plan.node(node_id).map(|n| n.kind) else {
            return Ok(Vec::new());
        };
        let mut matched_indices: SmallVec<[usize; 32]> = SmallVec::with_capacity(len);
        let mut values = Vec::with_capacity(len);
        for pos in 0..len {
            let Some(&child) = plan.children.get(start.saturating_add(pos)) else {
                continue;
            };
            let Some(name) = child.name else {
                return Err(self.mismatch(Mismatch::UnnamedComponent(pos)));
            };
            let (f_idx, field) = lookup
                .take(name)
                .ok_or_else(|| self.mismatch(Mismatch::MissingField(String::from(name))))?;
            matched_indices.push(f_idx);
            values.push(self.encode_plan_child(plan, child, pos, field, perm_pool)?);
        }
        if let Some(extra) = lookup.first_extra() {
            return Err(self.mismatch(Mismatch::ExtraField(String::from(extra))));
        }
        if matched_indices.len() == len {
            let perm_start = perm_pool.len();
            perm_pool.extend_from_slice(&matched_indices);
            plan.record_cached_tuple_perm(node_id, perm_start);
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

#[inline]
fn encode_scalar_fast(value: &AbiValue, scalar: AbiScalar) -> Option<DynSolValue> {
    match (scalar, value) {
        (AbiScalar::Bool, AbiValue::Bool(flag)) => Some(DynSolValue::Bool(*flag)),
        (AbiScalar::Uint(bits), AbiValue::Uint(word, _)) => (bits == MAX_INT_BITS
            || word.bit_len() <= usize::from(bits))
        .then(|| DynSolValue::Uint(*word, usize::from(bits))),
        (AbiScalar::Int(bits), AbiValue::Int(word, _)) => (bits == MAX_INT_BITS
            || fits_signed(*word, bits))
        .then(|| DynSolValue::Int(*word, usize::from(bits))),
        (AbiScalar::Address, AbiValue::Address(address)) => Some(DynSolValue::Address(*address)),
        (AbiScalar::FixedBytes(len), AbiValue::FixedBytes(word, value_len)) => (*value_len == len
            && (len == MAX_FIXED_BYTES || tail_is_zero(word, len)))
        .then(|| DynSolValue::FixedBytes(*word, usize::from(len))),
        (AbiScalar::Bytes, AbiValue::Bytes(raw)) => Some(DynSolValue::Bytes(raw.to_vec())),
        (AbiScalar::String, AbiValue::Text(text)) => {
            Some(DynSolValue::String(String::from(text.as_str())))
        }
        _ => None,
    }
}

#[inline]
fn measure_scalar_fast(value: &AbiValue, scalar: AbiScalar) -> Option<usize> {
    match (scalar, value) {
        (AbiScalar::Bool, AbiValue::Bool(_)) | (AbiScalar::Address, AbiValue::Address(_)) => {
            Some(WORD)
        }
        (AbiScalar::Uint(bits), AbiValue::Uint(word, _)) => {
            (word.bit_len() <= usize::from(bits)).then_some(WORD)
        }
        (AbiScalar::Int(bits), AbiValue::Int(word, _)) => fits_signed(*word, bits).then_some(WORD),
        (AbiScalar::FixedBytes(len), AbiValue::FixedBytes(word, value_len)) => {
            (*value_len == len && tail_is_zero(word, len)).then_some(WORD)
        }
        (AbiScalar::Bytes, AbiValue::Bytes(raw)) => padded_bytes_size(raw.len()),
        (AbiScalar::String, AbiValue::Text(text)) => padded_bytes_size(text.len()),
        _ => None,
    }
}

fn padded_bytes_size(len: usize) -> Option<usize> {
    WORD.checked_add(len.div_ceil(WORD).checked_mul(WORD)?)
}

#[inline]
fn write_word_at(out: &mut [u8], pos: usize, bytes: &[u8; WORD]) {
    if let Some(slot) = out.get_mut(pos..pos.saturating_add(WORD)) {
        slot.copy_from_slice(bytes);
    }
}

/// Writes `value` into the trailing bytes of a pre-zeroed 32-byte ABI word at `pos`.
#[inline]
fn write_usize_word_at(out: &mut [u8], pos: usize, value: usize) {
    const USIZE_BYTES: usize = size_of::<usize>();
    const OFFSET: usize = WORD.saturating_sub(USIZE_BYTES);
    let start = pos.saturating_add(OFFSET);
    if let Some(slot) = out.get_mut(start..pos.saturating_add(WORD)) {
        slot.copy_from_slice(&value.to_be_bytes());
    }
}

/// Writes a length-prefixed ABI `bytes`/`string` payload into a pre-zeroed slice at `pos`,
/// returning the padded byte length written.
#[inline]
fn write_dynamic_bytes_at(out: &mut [u8], pos: usize, raw: &[u8]) -> usize {
    write_usize_word_at(out, pos, raw.len());
    let data_start = pos.saturating_add(WORD);
    if let Some(slot) = out.get_mut(data_start..data_start.saturating_add(raw.len())) {
        slot.copy_from_slice(raw);
    }
    WORD.saturating_add(raw.len().div_ceil(WORD).saturating_mul(WORD))
}

fn write_plan_sequence(
    out: &mut [u8],
    base: usize,
    plan: &ShapePlan<'_>,
    root_id: usize,
    args: &[AbiValue],
    orders: &mut OrderCursor<'_>,
) -> usize {
    let (start, len, heads_len) = match plan.node(root_id).map(|n| &n.kind) {
        Some(PlanKind::Tuple {
            start,
            len,
            heads_len,
            ..
        }) => (*start, *len, heads_len.unwrap_or(0)),
        _ => return 0,
    };
    let mut head_cursor = base;
    let mut tail_cursor = base.saturating_add(heads_len);
    for (child, arg) in plan.children_slice(start, len).iter().zip(args) {
        let Some(child_node) = plan.node(child.node) else {
            continue;
        };
        if child_node.is_dynamic {
            write_usize_word_at(out, head_cursor, tail_cursor.saturating_sub(base));
            head_cursor = head_cursor.saturating_add(WORD);
            let written = write_plan_dynamic_value(out, tail_cursor, plan, child.node, arg, orders);
            tail_cursor = tail_cursor.saturating_add(written);
        } else {
            let written = write_plan_static_value(out, head_cursor, plan, child.node, arg, orders);
            head_cursor = head_cursor.saturating_add(written);
        }
    }
    tail_cursor.saturating_sub(base)
}

fn write_plan_static_sequence(
    out: &mut [u8],
    base: usize,
    plan: &ShapePlan<'_>,
    root_id: usize,
    args: &[AbiValue],
    orders: &mut OrderCursor<'_>,
) {
    let (start, len) = match plan.node(root_id).map(|n| &n.kind) {
        Some(PlanKind::Tuple { start, len, .. }) => (*start, *len),
        _ => return,
    };
    let mut cursor = base;
    for (child, arg) in plan.children_slice(start, len).iter().zip(args) {
        let written = write_plan_static_value(out, cursor, plan, child.node, arg, orders);
        cursor = cursor.saturating_add(written);
    }
}

fn write_plan_tuple_fields(
    out: &mut [u8],
    base: usize,
    plan: &ShapePlan<'_>,
    span: TupleSpan,
    fields: &[(Option<String>, AbiValue)],
    orders: &mut OrderCursor<'_>,
) -> usize {
    let children = plan.children_slice(span.start, span.len);
    let mut head_cursor = base;
    let mut tail_cursor = base.saturating_add(span.heads_len);
    if let Some(order) = orders.next_tuple_order(span.len) {
        for (child, &f_idx) in children.iter().zip(order) {
            let Some((_, field)) = fields.get(f_idx) else {
                continue;
            };
            let Some(child_node) = plan.node(child.node) else {
                continue;
            };
            if child_node.is_dynamic {
                write_usize_word_at(out, head_cursor, tail_cursor.saturating_sub(base));
                head_cursor = head_cursor.saturating_add(WORD);
                let written =
                    write_plan_dynamic_value(out, tail_cursor, plan, child.node, field, orders);
                tail_cursor = tail_cursor.saturating_add(written);
            } else {
                let written =
                    write_plan_static_value(out, head_cursor, plan, child.node, field, orders);
                head_cursor = head_cursor.saturating_add(written);
            }
        }
    } else {
        for (child, (_, field)) in children.iter().zip(fields) {
            let Some(child_node) = plan.node(child.node) else {
                continue;
            };
            if child_node.is_dynamic {
                write_usize_word_at(out, head_cursor, tail_cursor.saturating_sub(base));
                head_cursor = head_cursor.saturating_add(WORD);
                let written =
                    write_plan_dynamic_value(out, tail_cursor, plan, child.node, field, orders);
                tail_cursor = tail_cursor.saturating_add(written);
            } else {
                let written =
                    write_plan_static_value(out, head_cursor, plan, child.node, field, orders);
                head_cursor = head_cursor.saturating_add(written);
            }
        }
    }
    tail_cursor.saturating_sub(base)
}

fn write_plan_array_body(
    out: &mut [u8],
    base: usize,
    plan: &ShapePlan<'_>,
    elem_id: usize,
    items: &[AbiValue],
    orders: &mut OrderCursor<'_>,
) -> usize {
    if items.is_empty() {
        return 0;
    }
    let Some(elem_node) = plan.node(elem_id) else {
        return 0;
    };
    if elem_node.is_dynamic {
        let heads_len = items.len().saturating_mul(WORD);
        let mut head_cursor = base;
        let mut tail_cursor = base.saturating_add(heads_len);
        for item in items {
            write_usize_word_at(out, head_cursor, tail_cursor.saturating_sub(base));
            head_cursor = head_cursor.saturating_add(WORD);
            let written = write_plan_dynamic_value(out, tail_cursor, plan, elem_id, item, orders);
            tail_cursor = tail_cursor.saturating_add(written);
        }
        tail_cursor.saturating_sub(base)
    } else {
        let mut cursor = base;
        for item in items {
            let written = write_plan_static_value(out, cursor, plan, elem_id, item, orders);
            cursor = cursor.saturating_add(written);
        }
        cursor.saturating_sub(base)
    }
}

fn write_plan_dynamic_value(
    out: &mut [u8],
    pos: usize,
    plan: &ShapePlan<'_>,
    node_id: usize,
    value: &AbiValue,
    orders: &mut OrderCursor<'_>,
) -> usize {
    let Some(node) = plan.node(node_id) else {
        return 0;
    };
    match (node.kind, value) {
        (PlanKind::Scalar(AbiScalar::Bytes), AbiValue::Bytes(raw)) => {
            write_dynamic_bytes_at(out, pos, raw.as_ref())
        }
        (PlanKind::Scalar(AbiScalar::String), AbiValue::Text(text)) => {
            write_dynamic_bytes_at(out, pos, text.as_bytes())
        }
        (PlanKind::Array { elem }, AbiValue::Array(items)) => {
            write_usize_word_at(out, pos, items.len());
            let body =
                write_plan_array_body(out, pos.saturating_add(WORD), plan, elem, items, orders);
            WORD.saturating_add(body)
        }
        (PlanKind::FixedArray { elem, .. }, AbiValue::Array(items)) => {
            write_plan_array_body(out, pos, plan, elem, items, orders)
        }
        (
            PlanKind::Tuple {
                start,
                len,
                heads_len,
                ..
            },
            AbiValue::Tuple(fields),
        ) => write_plan_tuple_fields(
            out,
            pos,
            plan,
            TupleSpan {
                start,
                len,
                heads_len: heads_len.unwrap_or(0),
            },
            fields,
            orders,
        ),
        _ => 0,
    }
}

fn write_plan_static_value(
    out: &mut [u8],
    pos: usize,
    plan: &ShapePlan<'_>,
    node_id: usize,
    value: &AbiValue,
    orders: &mut OrderCursor<'_>,
) -> usize {
    let Some(node) = plan.node(node_id) else {
        return 0;
    };
    match (node.kind, value) {
        (PlanKind::Scalar(AbiScalar::Bool), AbiValue::Bool(flag)) => {
            if let Some(slot) = out.get_mut(pos.saturating_add(31)) {
                *slot = u8::from(*flag);
            }
            WORD
        }
        (PlanKind::Scalar(AbiScalar::Uint(_)), AbiValue::Uint(word, _)) => {
            write_word_at(out, pos, &word.to_be_bytes::<WORD>());
            WORD
        }
        (PlanKind::Scalar(AbiScalar::Int(_)), AbiValue::Int(word, _)) => {
            write_word_at(out, pos, &word.into_raw().to_be_bytes::<WORD>());
            WORD
        }
        (PlanKind::Scalar(AbiScalar::Address), AbiValue::Address(addr)) => {
            if let Some(slot) = out.get_mut(pos.saturating_add(12)..pos.saturating_add(WORD)) {
                slot.copy_from_slice(addr.as_slice());
            }
            WORD
        }
        (PlanKind::Scalar(AbiScalar::FixedBytes(_)), AbiValue::FixedBytes(word, _)) => {
            write_word_at(out, pos, &word.0);
            WORD
        }
        (PlanKind::FixedArray { elem, .. }, AbiValue::Array(items)) => {
            let mut cursor = pos;
            for item in items {
                let written = write_plan_static_value(out, cursor, plan, elem, item, orders);
                cursor = cursor.saturating_add(written);
            }
            cursor.saturating_sub(pos)
        }
        (PlanKind::Tuple { start, len, .. }, AbiValue::Tuple(fields)) => {
            let children = plan.children_slice(start, len);
            let mut cursor = pos;
            if let Some(order) = orders.next_tuple_order(len) {
                for (child, &f_idx) in children.iter().zip(order) {
                    if let Some((_, field)) = fields.get(f_idx) {
                        let written =
                            write_plan_static_value(out, cursor, plan, child.node, field, orders);
                        cursor = cursor.saturating_add(written);
                    }
                }
            } else {
                for (child, (_, field)) in children.iter().zip(fields) {
                    let written =
                        write_plan_static_value(out, cursor, plan, child.node, field, orders);
                    cursor = cursor.saturating_add(written);
                }
            }
            cursor.saturating_sub(pos)
        }
        _ => 0,
    }
}

/// Whether `value` is representable as `intN` with `bits = N` (a valid width).
#[inline]
fn fits_signed(value: I256, bits: u16) -> bool {
    if bits == 0 {
        return false;
    }
    if bits >= MAX_INT_BITS {
        return true;
    }
    let raw = value.into_raw();
    if bits <= 64 {
        let &[l0, l1, l2, l3] = raw.as_limbs();
        let hi_mask = u64::MAX.wrapping_shl(u32::from(bits).saturating_sub(1));
        let masked = l0 & hi_mask;
        return (masked == 0 && (l1 | l2 | l3) == 0)
            || (masked == hi_mask && (l1 & l2 & l3) == u64::MAX);
    }
    let mask = !u256_low_bits_mask(usize::from(bits).saturating_sub(1));
    let masked = raw & mask;
    masked.is_zero() || masked == mask
}

/// Whether every byte of `word` after the first `len` is zero.
#[inline]
fn tail_is_zero(word: &B256, len: u8) -> bool {
    if len > MAX_FIXED_BYTES {
        return false;
    }
    if len == MAX_FIXED_BYTES {
        return true;
    }
    if len == 0 {
        return *word == B256::ZERO;
    }
    let [m0, m1, m2, m3] = fixed_bytes_tail_mask_ne(len);
    let [w0, w1, w2, w3] = bytes_to_ne_u64x4(&word.0);
    ((w0 & m0) | (w1 & m1) | (w2 & m2) | (w3 & m3)) == 0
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
        // The single-pass decoder itself refuses them before expanding aliased offsets.
        let layout =
            |data: &[u8]| decode_tuple_sequence(components(&outputs), data, 0).map(|(_, len)| len);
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

    /// Independent `alloy-dyn-abi` reference decoder replicating the canonical round-trip check
    /// (`abi_decode_sequence` + `abi_encode_sequence == data` + strict width checks).
    fn reference_decode_outputs(
        data: &[u8],
        outputs: &AbiShape,
    ) -> Result<AbiValue, AbiShapeError> {
        let _components = validate_sequence(outputs)?;
        let undecodable = || AbiShapeError::Decode {
            ty: type_name(outputs),
        };
        let decoded = to_dyn_sol_type(outputs)
            .abi_decode_sequence(data)
            .map_err(|_| undecodable())?;
        if decoded.abi_encode_sequence().as_deref() != Some(data) {
            return Err(undecodable());
        }
        let AbiValue::Tuple(mut values) =
            reference_abi_value(decoded, outputs).ok_or_else(undecodable)?
        else {
            return Err(undecodable());
        };
        if values.len() == 1
            && let Some((_, only)) = values.pop()
        {
            return Ok(only);
        }
        Ok(AbiValue::Tuple(values))
    }

    fn reference_abi_value(value: DynSolValue, shape: &AbiShape) -> Option<AbiValue> {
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
            (AbiShape::Scalar(AbiScalar::String), DynSolValue::String(text)) => {
                AbiValue::Text(text)
            }
            (AbiShape::Array(element), DynSolValue::Array(items))
            | (AbiShape::FixedArray(element, _), DynSolValue::FixedArray(items)) => {
                AbiValue::Array(
                    items
                        .into_iter()
                        .map(|item| reference_abi_value(item, element))
                        .collect::<Option<_>>()?,
                )
            }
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
                                reference_abi_value(item, component)?,
                            ))
                        })
                        .collect::<Option<_>>()?,
                )
            }
            _ => return None,
        })
    }

    /// Independent `alloy-dyn-abi` reference call encoder via `encode_value`.
    fn reference_encode_call(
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
                encoder.enter(name.as_deref(), position, |enc| enc.value(arg, param))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut calldata = selector.to_vec();
        calldata.extend(DynSolValue::Tuple(values).abi_encode_params());
        Ok(Bytes::from(calldata))
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential test exercises all Solidity scalar, array, and named-tuple cases"
    )]
    fn abi_shape_differential_decode_and_encode_match_alloy_reference() {
        let sel = [0x12, 0x34, 0x56, 0x78];

        // 1. All scalar widths + boundary values (int8/int24/int256 min/max, bytes1/bytes4/bytes32,
        //    bytes 0/1/31/32/33/65, UTF-8 string).
        let scalars_shape = AbiShape::Tuple(vec![
            (Some(String::from("b")), AbiShape::Scalar(AbiScalar::Bool)),
            (
                Some(String::from("a")),
                AbiShape::Scalar(AbiScalar::Address),
            ),
            (
                Some(String::from("u8")),
                AbiShape::Scalar(AbiScalar::Uint(8)),
            ),
            (
                Some(String::from("u128")),
                AbiShape::Scalar(AbiScalar::Uint(128)),
            ),
            (
                Some(String::from("u256")),
                AbiShape::Scalar(AbiScalar::Uint(256)),
            ),
            (
                Some(String::from("i8_min")),
                AbiShape::Scalar(AbiScalar::Int(8)),
            ),
            (
                Some(String::from("i8_max")),
                AbiShape::Scalar(AbiScalar::Int(8)),
            ),
            (
                Some(String::from("i24_neg")),
                AbiShape::Scalar(AbiScalar::Int(24)),
            ),
            (
                Some(String::from("i24_pos")),
                AbiShape::Scalar(AbiScalar::Int(24)),
            ),
            (
                Some(String::from("i256_min")),
                AbiShape::Scalar(AbiScalar::Int(256)),
            ),
            (
                Some(String::from("fb1")),
                AbiShape::Scalar(AbiScalar::FixedBytes(1)),
            ),
            (
                Some(String::from("fb4")),
                AbiShape::Scalar(AbiScalar::FixedBytes(4)),
            ),
            (
                Some(String::from("fb32")),
                AbiShape::Scalar(AbiScalar::FixedBytes(32)),
            ),
            (
                Some(String::from("raw0")),
                AbiShape::Scalar(AbiScalar::Bytes),
            ),
            (
                Some(String::from("raw33")),
                AbiShape::Scalar(AbiScalar::Bytes),
            ),
            (
                Some(String::from("txt")),
                AbiShape::Scalar(AbiScalar::String),
            ),
        ]);
        let scalars_args = vec![
            AbiValue::Bool(true),
            AbiValue::Address(HOLDER),
            AbiValue::Uint(U256::from(255_u64), 8),
            AbiValue::Uint(U256::from(u128::MAX), 128),
            AbiValue::Uint(U256::MAX, 256),
            AbiValue::Int(I256::try_from(-128_i64).expect("i8 min"), 8),
            AbiValue::Int(I256::try_from(127_i64).expect("i8 max"), 8),
            AbiValue::Int(I256::try_from(-8_388_608_i64).expect("i24 min"), 24),
            AbiValue::Int(I256::try_from(8_388_607_i64).expect("i24 max"), 24),
            AbiValue::Int(I256::MIN, 256),
            AbiValue::FixedBytes(B256::right_padding_from(&[0xfe]), 1),
            AbiValue::FixedBytes(B256::right_padding_from(&[0xde, 0xad, 0xbe, 0xef]), 4),
            AbiValue::FixedBytes(B256::repeat_byte(0xa5), 32),
            AbiValue::Bytes(Bytes::new()),
            AbiValue::Bytes(Bytes::from(vec![0x5a; 33])),
            AbiValue::Text(String::from("glacier-ledger-€-🚀")),
        ];
        let fast_call = encode_call(sel, &scalars_args, &scalars_shape).expect("fast encode");
        let ref_call =
            reference_encode_call(sel, &scalars_args, &scalars_shape).expect("ref encode");
        assert_eq!(fast_call, ref_call, "scalar call encoding parity");
        let body = fast_call.get(4..).expect("selector prefix");
        assert_eq!(
            decode_outputs(body, &scalars_shape),
            reference_decode_outputs(body, &scalars_shape),
            "scalar output decoding parity"
        );

        // 2. Fixed array of dynamic elements (`bytes[2]`, `tuple(address, bytes)[2]`) + dynamic
        //    array of dynamic structs + nested static/dynamic tuples.
        let dyn_struct = AbiShape::Tuple(vec![
            (
                Some(String::from("who")),
                AbiShape::Scalar(AbiScalar::Address),
            ),
            (
                Some(String::from("payload")),
                AbiShape::Scalar(AbiScalar::Bytes),
            ),
        ]);
        let complex_shape = AbiShape::Tuple(vec![
            (
                Some(String::from("fixed_bytes_arr")),
                AbiShape::FixedArray(Box::new(AbiShape::Scalar(AbiScalar::Bytes)), 2),
            ),
            (
                Some(String::from("fixed_struct_arr")),
                AbiShape::FixedArray(Box::new(dyn_struct.clone()), 2),
            ),
            (
                Some(String::from("dyn_struct_arr")),
                AbiShape::Array(Box::new(dyn_struct)),
            ),
            (
                Some(String::from("empty_arr")),
                AbiShape::Array(Box::new(AbiShape::Scalar(AbiScalar::String))),
            ),
        ]);
        let make_struct = |addr: Address, raw: &'static [u8]| {
            named(vec![
                ("who", AbiValue::Address(addr)),
                ("payload", AbiValue::Bytes(Bytes::from_static(raw))),
            ])
        };
        let complex_args = vec![
            AbiValue::Array(vec![
                AbiValue::Bytes(Bytes::from_static(b"a")),
                AbiValue::Bytes(Bytes::from_static(b"01234567890123456789012345678901")),
            ]),
            AbiValue::Array(vec![
                make_struct(HOLDER, b"\x01\x02"),
                make_struct(TOKEN, b""),
            ]),
            AbiValue::Array(vec![
                make_struct(TOKEN, b"\xff\xee\xdd"),
                make_struct(HOLDER, b"hello world"),
            ]),
            AbiValue::Array(Vec::new()),
        ];
        let fast_complex = encode_call(sel, &complex_args, &complex_shape).expect("fast complex");
        let ref_complex =
            reference_encode_call(sel, &complex_args, &complex_shape).expect("ref complex");
        assert_eq!(fast_complex, ref_complex, "complex call encoding parity");
        let complex_body = fast_complex.get(4..).expect("selector prefix");
        assert_eq!(
            decode_outputs(complex_body, &complex_shape),
            reference_decode_outputs(complex_body, &complex_shape),
            "complex output decoding parity"
        );

        // 3. Large (>16 fields) shuffled named tuple exercising the BTreeMap lookup branch.
        let large_components: Vec<(Option<String>, AbiShape)> = (0..20_usize)
            .map(|idx| {
                let shape = if idx.is_multiple_of(5) {
                    AbiShape::Scalar(AbiScalar::Bytes)
                } else {
                    AbiShape::Scalar(AbiScalar::Uint(256))
                };
                (Some(format!("field_{idx:02}")), shape)
            })
            .collect();
        let large_tuple_shape = AbiShape::Tuple(vec![(
            Some(String::from("big")),
            AbiShape::Tuple(large_components),
        )]);
        let large_fields: Vec<(Option<String>, AbiValue)> = (0..20_usize)
            .rev()
            .map(|idx| {
                let val = if idx.is_multiple_of(5) {
                    AbiValue::Bytes(Bytes::from(vec![u8::try_from(idx).expect("small"); 3]))
                } else {
                    AbiValue::Uint(U256::from(idx), 256)
                };
                (Some(format!("field_{idx:02}")), val)
            })
            .collect();
        let large_args = vec![AbiValue::Tuple(large_fields)];
        let fast_large = encode_call(sel, &large_args, &large_tuple_shape).expect("fast large");
        let ref_large =
            reference_encode_call(sel, &large_args, &large_tuple_shape).expect("ref large");
        assert_eq!(
            fast_large, ref_large,
            "large shuffled tuple encoding parity"
        );
        let large_body = fast_large.get(4..).expect("selector prefix");
        assert_eq!(
            decode_outputs(large_body, &large_tuple_shape),
            reference_decode_outputs(large_body, &large_tuple_shape),
            "large tuple decoding parity"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "adversarial test exercises all non-canonical ABI rejection categories"
    )]
    fn abi_shape_adversarial_non_canonical_payloads_match_reference_reject() {
        // A. Dirty upper bits on uint8, bool, address, int24, bytes4.
        let int24_shape = AbiShape::Tuple(vec![(None, AbiShape::Scalar(AbiScalar::Int(24)))]);
        let neg_60_canonical = encode_call(
            [0; 4],
            &[AbiValue::Int(I256::try_from(-60_i64).expect("fits"), 24)],
            &int24_shape,
        )
        .expect("encode")
        .slice(4..);
        assert_eq!(
            decode_outputs(&neg_60_canonical, &int24_shape),
            reference_decode_outputs(&neg_60_canonical, &int24_shape)
        );
        // Corrupt sign-extension padding on negative int24 (`0xfe` instead of `0xff`) and on
        // positive int24 (`0x01` in byte 0).
        let mut neg_60_bad_sign = neg_60_canonical.to_vec();
        if let Some(b) = neg_60_bad_sign.get_mut(0) {
            *b = 0xfe;
        }
        let mut neg_60_zero_pad = neg_60_canonical.to_vec();
        if let Some(pad) = neg_60_zero_pad.get_mut(..29) {
            pad.fill(0x00);
        }
        let mut pos_60_dirty = [0_u8; 32];
        if let Some(b) = pos_60_dirty.get_mut(31) {
            *b = 60;
        }
        if let Some(b) = pos_60_dirty.get_mut(28) {
            *b = 0xff;
        }
        for bad in [
            &neg_60_bad_sign[..],
            &neg_60_zero_pad[..],
            &pos_60_dirty[..],
        ] {
            assert_eq!(
                decode_outputs(bad, &int24_shape).map_err(|e| e.diag_code()),
                Err(DiagCode::E3004),
                "int24 bad padding rejected"
            );
            assert_eq!(
                reference_decode_outputs(bad, &int24_shape).map_err(|e| e.diag_code()),
                Err(DiagCode::E3004),
                "reference agrees on int24 reject"
            );
        }

        // B. Dirty trailing zero-padding on fixed `bytes4`, dynamic `bytes`, and `string`,
        //    plus invalid UTF-8 in `string`.
        let fb4_shape = AbiShape::Tuple(vec![(None, AbiShape::Scalar(AbiScalar::FixedBytes(4)))]);
        let mut fb4_dirty = [0_u8; 32];
        if let Some(b) = fb4_dirty.get_mut(0) {
            *b = 0xaa;
        }
        if let Some(b) = fb4_dirty.get_mut(4) {
            *b = 0x01;
        }
        assert_eq!(
            decode_outputs(&fb4_dirty, &fb4_shape).map_err(|e| e.diag_code()),
            Err(DiagCode::E3004)
        );
        assert_eq!(
            reference_decode_outputs(&fb4_dirty, &fb4_shape).map_err(|e| e.diag_code()),
            Err(DiagCode::E3004)
        );

        let bytes_shape = AbiShape::Tuple(vec![(None, AbiShape::Scalar(AbiScalar::Bytes))]);
        let mut dyn_bytes = encode_call(
            [0; 4],
            &[AbiValue::Bytes(Bytes::from_static(b"abc"))],
            &bytes_shape,
        )
        .expect("encode")
        .slice(4..)
        .to_vec();
        // Payload is at offset 64..67; padding is 67..96. Set byte 67 = 1.
        if let Some(b) = dyn_bytes.get_mut(67) {
            *b = 1;
        }
        assert_eq!(
            decode_outputs(&dyn_bytes, &bytes_shape).map_err(|e| e.diag_code()),
            Err(DiagCode::E3004)
        );
        assert_eq!(
            reference_decode_outputs(&dyn_bytes, &bytes_shape).map_err(|e| e.diag_code()),
            Err(DiagCode::E3004)
        );

        let string_shape = AbiShape::Tuple(vec![(None, AbiShape::Scalar(AbiScalar::String))]);
        let mut bad_utf8 = Vec::new();
        bad_utf8.extend(word(32));
        bad_utf8.extend(word(2));
        let mut w = [0_u8; 32];
        if let Some(head) = w.get_mut(..2) {
            head.copy_from_slice(&[0xff, 0xfe]);
        }
        bad_utf8.extend(w);
        assert_eq!(
            decode_outputs(&bad_utf8, &string_shape).map_err(|e| e.diag_code()),
            Err(DiagCode::E3004)
        );
        assert_eq!(
            reference_decode_outputs(&bad_utf8, &string_shape).map_err(|e| e.diag_code()),
            Err(DiagCode::E3004)
        );

        // C. Truncated dynamic array, swapped dynamic offsets, trailing bytes, non-empty empty-tuple.
        let two_bytes_shape = AbiShape::Tuple(vec![
            (Some(String::from("a")), AbiShape::Scalar(AbiScalar::Bytes)),
            (Some(String::from("b")), AbiShape::Scalar(AbiScalar::Bytes)),
        ]);
        let valid_two = encode_call(
            [0; 4],
            &[
                AbiValue::Bytes(Bytes::from_static(b"first")),
                AbiValue::Bytes(Bytes::from_static(b"second")),
            ],
            &two_bytes_shape,
        )
        .expect("encode")
        .slice(4..)
        .to_vec();
        // Swap the two head offsets (128, 64 instead of 64, 128).
        let mut swapped = valid_two.clone();
        if let Some(h0) = swapped.get_mut(..32) {
            h0.copy_from_slice(&word(128));
        }
        if let Some(h1) = swapped.get_mut(32..64) {
            h1.copy_from_slice(&word(64));
        }
        assert_eq!(
            decode_outputs(&swapped, &two_bytes_shape).map_err(|e| e.diag_code()),
            Err(DiagCode::E3004)
        );
        assert_eq!(
            reference_decode_outputs(&swapped, &two_bytes_shape).map_err(|e| e.diag_code()),
            Err(DiagCode::E3004)
        );

        // Truncate at every prefix length.
        for cut in 0..valid_two.len() {
            let prefix = valid_two.get(..cut).expect("prefix");
            assert_eq!(
                decode_outputs(prefix, &two_bytes_shape).map_err(|e| e.diag_code()),
                Err(DiagCode::E3004),
                "cut {cut}"
            );
            assert_eq!(
                reference_decode_outputs(prefix, &two_bytes_shape).map_err(|e| e.diag_code()),
                Err(DiagCode::E3004),
                "ref cut {cut}"
            );
        }

        // Trailing byte on empty output tuple.
        let empty_tuple = AbiShape::Tuple(Vec::new());
        assert_eq!(
            decode_outputs(&[0], &empty_tuple).map_err(|e| e.diag_code()),
            Err(DiagCode::E3004)
        );
        assert_eq!(
            reference_decode_outputs(&[0], &empty_tuple).map_err(|e| e.diag_code()),
            Err(DiagCode::E3004)
        );
    }

    #[test]
    fn abi_shape_encode_call_errors_match_reference() {
        let allocate = function(ALLOCATE);
        let cases: Vec<Vec<AbiValue>> = vec![
            // Wrong top-level arity
            vec![uint(1, 256)],
            // Wrong scalar kind
            vec![
                AbiValue::Bool(true),
                AbiValue::Array(Vec::new()),
                uint(1, 256),
            ],
            // Out of range uint8
            vec![uint(1, 256), AbiValue::Array(Vec::new()), uint(256, 256)],
            // Missing named field
            vec![
                uint(1, 256),
                AbiValue::Array(vec![named(vec![("chainId", uint(8453, 256))])]),
                uint(1, 256),
            ],
            // Extra named field
            vec![
                uint(1, 256),
                AbiValue::Array(vec![named(vec![
                    ("chainId", uint(8453, 256)),
                    ("recipient", AbiValue::Address(HOLDER)),
                    ("data", AbiValue::Bytes(Bytes::new())),
                    ("z_extra", uint(0, 256)),
                    ("a_extra", uint(0, 256)),
                ])]),
                uint(1, 256),
            ],
            // Mixed named and positional fields
            vec![
                uint(1, 256),
                AbiValue::Array(vec![AbiValue::Tuple(vec![
                    (Some(String::from("chainId")), uint(8453, 256)),
                    (None, AbiValue::Address(HOLDER)),
                ])]),
                uint(1, 256),
            ],
            // Duplicate named field
            vec![
                uint(1, 256),
                AbiValue::Array(vec![named(vec![
                    ("chainId", uint(8453, 256)),
                    ("chainId", uint(1, 256)),
                ])]),
                uint(1, 256),
            ],
        ];
        for args in cases {
            assert_eq!(
                encode_call(allocate.selector, &args, &allocate.inputs),
                reference_encode_call(allocate.selector, &args, &allocate.inputs),
                "error parity for args {args:?}"
            );
        }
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
            let args: Vec<AbiValue> = values.iter().map(|(_, v)| v.clone()).collect();
            let sel = [0xaa, 0xbb, 0xcc, 0xdd];
            let fast_call = encode_call(sel, &args, &outputs).expect("fast encode");
            let ref_call = reference_encode_call(sel, &args, &outputs).expect("ref encode");
            prop_assert_eq!(&fast_call, &ref_call);

            let data = fast_call.get(4..).expect("selector");
            let expected = match AbiValue::Tuple(values) {
                AbiValue::Tuple(mut fields) if fields.len() == 1 => {
                    fields.pop().map(|(_, only)| only).expect("one field")
                }
                other => other,
            };
            let fast_dec = decode_outputs(data, &outputs);
            let ref_dec = reference_decode_outputs(data, &outputs);
            prop_assert_eq!(&fast_dec, &Ok(expected));
            prop_assert_eq!(fast_dec, ref_dec);
        }

        #[test]
        fn abi_shape_mutated_payload_matches_reference(
            cases in vec(case(), 1..3),
            flip_idx in any::<usize>(),
            flip_mask in 1_u8..=255_u8,
        ) {
            let (shapes, values): (Vec<_>, Vec<_>) = cases
                .into_iter()
                .enumerate()
                .map(|(index, (shape, value))| {
                    let name = format!("out{index}");
                    ((Some(name.clone()), shape), (Some(name), value))
                })
                .unzip();
            let outputs = AbiShape::Tuple(shapes);
            let args: Vec<AbiValue> = values.into_iter().map(|(_, v)| v).collect();
            let mut mutated = encode_call([0; 4], &args, &outputs)
                .expect("encodes")
                .slice(4..)
                .to_vec();
            if !mutated.is_empty() {
                let pos = flip_idx.checked_rem(mutated.len()).unwrap_or(0);
                if let Some(slot) = mutated.get_mut(pos) {
                    *slot ^= flip_mask;
                }
            }
            let fast = decode_outputs(&mutated, &outputs);
            let reference = reference_decode_outputs(&mutated, &outputs);
            prop_assert_eq!(fast, reference);
        }
    }

    #[test]
    fn bitmask_helpers_and_int_uint_array_fast_paths_match_reference() {
        assert!(!fits_signed(I256::ZERO, 0));
        assert!(fits_signed(I256::MIN, 256));
        assert!(fits_signed(I256::MAX, 256));
        assert!(!tail_is_zero(&B256::ZERO, 33));
        assert!(tail_is_zero(&B256::ZERO, 0));
        assert!(!tail_is_zero(&B256::repeat_byte(1), 0));
        assert!(tail_is_zero(&B256::repeat_byte(0xff), 32));

        for bits in (8_u16..=256).step_by(8) {
            let max_u = u256_low_bits_mask(usize::from(bits));
            let shape_u = AbiShape::Tuple(vec![(
                None,
                AbiShape::Array(Box::new(AbiShape::Scalar(AbiScalar::Uint(bits)))),
            )]);
            let vals_u = vec![
                AbiValue::Uint(U256::ZERO, bits),
                AbiValue::Uint(max_u, bits),
            ];
            let encoded = encode_call([1, 2, 3, 4], &[AbiValue::Array(vals_u.clone())], &shape_u)
                .expect("encodes canonical uint[]");
            let body_u = encoded.get(4..).expect("selector");
            let decoded = decode_outputs(body_u, &shape_u).expect("decodes canonical uint[]");
            assert_eq!(decoded, AbiValue::Array(vals_u));
            assert_eq!(
                reference_decode_outputs(body_u, &shape_u).expect("ref uint[]"),
                decoded
            );
            if bits < 256 {
                let overflow = max_u.saturating_add(U256::from(1_u8));
                let err = encode_call(
                    [1, 2, 3, 4],
                    &[AbiValue::Array(vec![AbiValue::Uint(overflow, bits)])],
                    &shape_u,
                )
                .expect_err("rejects uint overflow");
                assert_eq!(err.diag_code(), DiagCode::E3101);
                let mut dirty = body_u.to_vec();
                if let Some(slot) = dirty.get_mut(64) {
                    *slot |= 0x01;
                }
                assert_eq!(
                    decode_outputs(&dirty, &shape_u).map_err(|e| e.diag_code()),
                    Err(DiagCode::E3004)
                );
            }

            let half_mask = u256_low_bits_mask(usize::from(bits).saturating_sub(1));
            let max_pos = I256::from_raw(half_mask);
            let min_neg = I256::from_raw(!half_mask);
            assert!(fits_signed(max_pos, bits));
            assert!(fits_signed(min_neg, bits));
            let shape_i = AbiShape::Tuple(vec![(
                None,
                AbiShape::Array(Box::new(AbiShape::Scalar(AbiScalar::Int(bits)))),
            )]);
            let vals_i = vec![
                AbiValue::Int(I256::ZERO, bits),
                AbiValue::Int(I256::MINUS_ONE, bits),
                AbiValue::Int(max_pos, bits),
                AbiValue::Int(min_neg, bits),
            ];
            let enc_i = encode_call([5, 6, 7, 8], &[AbiValue::Array(vals_i.clone())], &shape_i)
                .expect("encodes canonical int[]");
            let body_i = enc_i.get(4..).expect("selector");
            let dec_i = decode_outputs(body_i, &shape_i).expect("decodes canonical int[]");
            assert_eq!(dec_i, AbiValue::Array(vals_i));
            assert_eq!(
                reference_decode_outputs(body_i, &shape_i).expect("ref int[]"),
                dec_i
            );
            if bits < 256 {
                let too_pos = I256::from_raw(max_pos.into_raw().saturating_add(U256::from(1_u8)));
                let too_neg = I256::from_raw(min_neg.into_raw().saturating_sub(U256::from(1_u8)));
                assert!(!fits_signed(too_pos, bits));
                assert!(!fits_signed(too_neg, bits));
                let err_i = encode_call(
                    [5, 6, 7, 8],
                    &[AbiValue::Array(vec![AbiValue::Int(too_pos, bits)])],
                    &shape_i,
                )
                .expect_err("rejects int overflow");
                assert_eq!(err_i.diag_code(), DiagCode::E3101);
                let mut dirty_pos = body_i.to_vec();
                if let Some(slot) = dirty_pos.get_mut(64) {
                    *slot = 0x80;
                }
                assert_eq!(
                    decode_outputs(&dirty_pos, &shape_i).map_err(|e| e.diag_code()),
                    Err(DiagCode::E3004)
                );
                let mut dirty_neg = body_i.to_vec();
                if let Some(slot) = dirty_neg.get_mut(96) {
                    *slot = 0xfe;
                }
                assert_eq!(
                    decode_outputs(&dirty_neg, &shape_i).map_err(|e| e.diag_code()),
                    Err(DiagCode::E3004)
                );
            }
        }
    }

    #[test]
    fn fixed_bytes_array_fast_path_and_invalid_shape_precedence() {
        for len in 1_u8..=32 {
            let mut raw = [0_u8; 32];
            for slot in raw.iter_mut().take(usize::from(len)) {
                *slot = 0xab;
            }
            let shape_b = AbiShape::Tuple(vec![(
                None,
                AbiShape::Array(Box::new(AbiShape::Scalar(AbiScalar::FixedBytes(len)))),
            )]);
            let vals_b = vec![AbiValue::FixedBytes(B256::from(raw), len)];
            let enc_b = encode_call([9, 9, 9, 9], &[AbiValue::Array(vals_b.clone())], &shape_b)
                .expect("encodes bytesN[]");
            let body_b = enc_b.get(4..).expect("selector");
            assert_eq!(
                decode_outputs(body_b, &shape_b).expect("decodes bytesN[]"),
                AbiValue::Array(vals_b)
            );
            if len < 32 {
                let mut dirty = body_b.to_vec();
                if let Some(slot) = dirty.get_mut(95) {
                    *slot = 0x01;
                }
                assert_eq!(
                    decode_outputs(&dirty, &shape_b).map_err(|e| e.diag_code()),
                    Err(DiagCode::E3004)
                );
            }
        }

        let bad_single = AbiShape::Tuple(vec![(None, AbiShape::Scalar(AbiScalar::Uint(7)))]);
        assert_eq!(
            decode_outputs(&[], &bad_single),
            Err(AbiShapeError::InvalidShape(ShapeDefect::IntWidth(7)))
        );
        let bad_arr = AbiShape::Tuple(vec![(
            None,
            AbiShape::Array(Box::new(AbiShape::Scalar(AbiScalar::FixedBytes(33)))),
        )]);
        assert_eq!(
            decode_outputs(&[], &bad_arr),
            Err(AbiShapeError::InvalidShape(ShapeDefect::FixedBytesWidth(
                33
            )))
        );
        assert_eq!(
            encode_call([0; 4], &[], &bad_arr),
            Err(AbiShapeError::InvalidShape(ShapeDefect::FixedBytesWidth(
                33
            )))
        );
        let bad_flat = AbiShape::Tuple(vec![
            (None, AbiShape::Scalar(AbiScalar::Address)),
            (None, AbiShape::Scalar(AbiScalar::Int(12))),
        ]);
        assert_eq!(
            decode_outputs(&[], &bad_flat),
            Err(AbiShapeError::InvalidShape(ShapeDefect::IntWidth(12)))
        );
    }

    #[test]
    fn static_struct_array_fast_path_mismatch_and_reordered_parity() {
        let struct_shape = AbiShape::Tuple(vec![(
            Some(String::from("items")),
            AbiShape::Array(Box::new(AbiShape::Tuple(vec![
                (
                    Some(String::from("who")),
                    AbiShape::Scalar(AbiScalar::Address),
                ),
                (
                    Some(String::from("tick")),
                    AbiShape::Scalar(AbiScalar::Int(24)),
                ),
                (
                    Some(String::from("slots")),
                    AbiShape::FixedArray(Box::new(AbiShape::Scalar(AbiScalar::Uint(16))), 2),
                ),
            ]))),
        )]);
        let bad_args = [AbiValue::Array(vec![
            named(vec![
                ("who", AbiValue::Address(HOLDER)),
                (
                    "tick",
                    AbiValue::Int(I256::try_from(-10_i32).expect("i24"), 24),
                ),
                ("slots", AbiValue::Array(vec![uint(1, 16), uint(2, 16)])),
            ]),
            named(vec![
                ("who", AbiValue::Address(TOKEN)),
                (
                    "tick",
                    AbiValue::Int(I256::try_from(10_i32).expect("i24"), 24),
                ),
                (
                    "slots",
                    AbiValue::Array(vec![uint(3, 16), uint(70_000, 16)]),
                ),
            ]),
        ])];
        let err = encode_call([0xaa; 4], &bad_args, &struct_shape).expect_err("rejects u16");
        assert_eq!(
            err,
            AbiShapeError::Mismatch {
                path: String::from("items[1].slots[1]"),
                problem: Mismatch::OutOfRange {
                    expected: String::from("uint16"),
                },
            }
        );
        let reordered = [AbiValue::Array(vec![named(vec![
            ("slots", AbiValue::Array(vec![uint(11, 16), uint(22, 16)])),
            (
                "tick",
                AbiValue::Int(I256::try_from(-42_i32).expect("i24"), 24),
            ),
            ("who", AbiValue::Address(HOLDER)),
        ])])];
        let canonical = [AbiValue::Array(vec![named(vec![
            ("who", AbiValue::Address(HOLDER)),
            (
                "tick",
                AbiValue::Int(I256::try_from(-42_i32).expect("i24"), 24),
            ),
            ("slots", AbiValue::Array(vec![uint(11, 16), uint(22, 16)])),
        ])])];
        let enc_reordered = encode_call([0xbb; 4], &reordered, &struct_shape).expect("reordered");
        let enc_canonical = encode_call([0xbb; 4], &canonical, &struct_shape).expect("canonical");
        assert_eq!(enc_reordered, enc_canonical);
        assert_eq!(
            decode_outputs(enc_canonical.get(4..).expect("selector"), &struct_shape)
                .expect("roundtrip"),
            canonical.first().expect("canonical").clone()
        );
    }

    #[test]
    fn wide_heap_field_lookup_matches_order_and_all_error_classes() {
        let count = 48_usize;
        let components: Vec<(Option<String>, AbiShape)> = (0..count)
            .map(|i| {
                (
                    Some(format!("f_{i:02}")),
                    AbiShape::Scalar(AbiScalar::Uint(256)),
                )
            })
            .collect();
        let tuple_shape = AbiShape::Tuple(components);
        let call_shape = AbiShape::Tuple(vec![(Some(String::from("wide")), tuple_shape.clone())]);

        let rev_fields: Vec<(Option<String>, AbiValue)> = (0..count)
            .rev()
            .map(|i| {
                let n = u64::try_from(i.saturating_add(1)).expect("u64");
                (Some(format!("f_{i:02}")), uint(n, 256))
            })
            .collect();
        let val = AbiValue::Tuple(rev_fields.clone());
        let encoded_val = encode_value(&val, &tuple_shape).expect("wide encode_value");
        let encoded_call = encode_call(
            [0x11, 0x22, 0x33, 0x44],
            std::slice::from_ref(&val),
            &call_shape,
        )
        .expect("wide call");
        let ref_call = reference_encode_call(
            [0x11, 0x22, 0x33, 0x44],
            std::slice::from_ref(&val),
            &call_shape,
        )
        .expect("wide ref call");
        assert_eq!(encoded_call, ref_call);
        let DynSolValue::Tuple(items) = encoded_val else {
            assert!(matches!(encoded_val, DynSolValue::Tuple(_)));
            return;
        };
        assert_eq!(items.len(), count);
        assert_eq!(
            items.first(),
            Some(&DynSolValue::Uint(U256::from(1_u64), 256))
        );
        assert_eq!(
            items.last(),
            Some(&DynSolValue::Uint(U256::from(48_u64), 256))
        );

        // Extra fields must report the lexicographically smallest extra name (matching BTreeMap).
        let mut with_extras = rev_fields.clone();
        with_extras.push((Some(String::from("z_extra")), uint(99, 256)));
        with_extras.push((Some(String::from("a_extra")), uint(100, 256)));
        with_extras.push((Some(String::from("m_extra")), uint(101, 256)));
        assert_eq!(
            encode_value(&AbiValue::Tuple(with_extras.clone()), &tuple_shape),
            Err(AbiShapeError::Mismatch {
                path: String::new(),
                problem: Mismatch::ExtraField(String::from("a_extra")),
            })
        );
        assert_eq!(
            encode_call([0x11; 4], &[AbiValue::Tuple(with_extras)], &call_shape),
            Err(AbiShapeError::Mismatch {
                path: String::from("wide"),
                problem: Mismatch::ExtraField(String::from("a_extra")),
            })
        );

        // Duplicate field -> MixedFields.
        let mut with_dup = rev_fields.clone();
        if let Some(first) = with_dup.first_mut() {
            first.0 = Some(String::from("f_05"));
        }
        assert_eq!(
            encode_value(&AbiValue::Tuple(with_dup), &tuple_shape),
            Err(AbiShapeError::Mismatch {
                path: String::new(),
                problem: Mismatch::MixedFields,
            })
        );

        // Unnamed mixed field -> MixedFields.
        let mut with_unnamed = rev_fields.clone();
        if let Some(slot) = with_unnamed.get_mut(10) {
            slot.0 = None;
        }
        assert_eq!(
            encode_value(&AbiValue::Tuple(with_unnamed), &tuple_shape),
            Err(AbiShapeError::Mismatch {
                path: String::new(),
                problem: Mismatch::MixedFields,
            })
        );

        // Missing field -> MissingField.
        let mut missing = rev_fields;
        missing.pop();
        assert_eq!(
            encode_value(&AbiValue::Tuple(missing), &tuple_shape),
            Err(AbiShapeError::Mismatch {
                path: String::new(),
                problem: Mismatch::MissingField(String::from("f_00")),
            })
        );
    }

    #[test]
    fn multi_order_permutation_cache_and_late_mismatch_fallback_parity() {
        let count = 40_usize;
        let struct_shape = AbiShape::Tuple(
            (0..count)
                .map(|i| {
                    let s = if i % 2 == 0 {
                        AbiScalar::Uint(128)
                    } else {
                        AbiScalar::Address
                    };
                    (Some(format!("k_{i:02}")), AbiShape::Scalar(s))
                })
                .collect(),
        );
        let arr_shape = AbiShape::Array(Box::new(struct_shape));
        let call_shape = AbiShape::Tuple(vec![(Some(String::from("rows")), arr_shape.clone())]);

        let make_row = |seed: usize, variant: usize| -> AbiValue {
            let mut idxs: Vec<usize> = (0..count).collect();
            match variant % 5 {
                0 => idxs.reverse(),
                1 => idxs.rotate_left(7),
                2 => {
                    idxs.rotate_right(11);
                    idxs.reverse();
                }
                3 => idxs.rotate_left(19),
                _ => {
                    for chunk in idxs.chunks_mut(4) {
                        chunk.reverse();
                    }
                }
            }
            AbiValue::Tuple(
                idxs.into_iter()
                    .map(|idx| {
                        let v = if idx % 2 == 0 {
                            let n = u64::try_from(seed.saturating_mul(100).saturating_add(idx))
                                .expect("u64");
                            uint(n, 128)
                        } else {
                            AbiValue::Address(HOLDER)
                        };
                        (Some(format!("k_{idx:02}")), v)
                    })
                    .collect(),
            )
        };

        // 5 distinct permutations force cache population + ring wraparound across both paths.
        let rows = AbiValue::Array((0..15).map(|i| make_row(i, i)).collect());
        let enc_call = encode_call(
            [0xde, 0xad, 0xbe, 0xef],
            std::slice::from_ref(&rows),
            &call_shape,
        )
        .expect("multi-order call");
        let ref_call = reference_encode_call(
            [0xde, 0xad, 0xbe, 0xef],
            std::slice::from_ref(&rows),
            &call_shape,
        )
        .expect("multi-order ref");
        assert_eq!(enc_call, ref_call);
        let enc_val = encode_value(&rows, &arr_shape).expect("multi-order value");
        let mut manual = vec![0xde, 0xad, 0xbe, 0xef];
        manual.extend(DynSolValue::Tuple(vec![enc_val]).abi_encode_params());
        assert_eq!(enc_call, Bytes::from(manual));

        // Late mismatch on element 7 after single-pass cached perms were recorded must fall back
        // cleanly (clearing cached perms before 2-pass) and report exact diagnostic path.
        let mut bad_rows_vec: Vec<AbiValue> = (0..10).map(|i| make_row(i, i % 3)).collect();
        if let Some(AbiValue::Tuple(fields)) = bad_rows_vec.get_mut(7) {
            for (name, val) in fields.iter_mut() {
                if name.as_deref() == Some("k_02") {
                    *val = AbiValue::Uint(U256::MAX, 256);
                }
            }
        }
        let bad_rows = AbiValue::Array(bad_rows_vec);
        assert_eq!(
            encode_call(
                [0xde, 0xad, 0xbe, 0xef],
                std::slice::from_ref(&bad_rows),
                &call_shape,
            ),
            Err(AbiShapeError::Mismatch {
                path: String::from("rows[7].k_02"),
                problem: Mismatch::OutOfRange {
                    expected: String::from("uint128"),
                },
            })
        );
        assert_eq!(
            encode_value(&bad_rows, &arr_shape),
            Err(AbiShapeError::Mismatch {
                path: String::from("[7].k_02"),
                problem: Mismatch::OutOfRange {
                    expected: String::from("uint128"),
                },
            })
        );
    }

    #[test]
    fn encode_value_scalar_array_fast_paths_and_error_paths() {
        let u128_arr = AbiShape::Array(Box::new(AbiShape::Scalar(AbiScalar::Uint(128))));
        let bad = AbiValue::Array(vec![
            uint(1, 128),
            uint(2, 128),
            AbiValue::Uint(U256::MAX, 256),
        ]);
        assert_eq!(
            encode_value(&bad, &u128_arr),
            Err(AbiShapeError::Mismatch {
                path: String::from("[2]"),
                problem: Mismatch::OutOfRange {
                    expected: String::from("uint128"),
                },
            })
        );

        let fixed_addr = AbiShape::FixedArray(Box::new(AbiShape::Scalar(AbiScalar::Address)), 2);
        assert_eq!(
            encode_value(
                &AbiValue::Array(vec![AbiValue::Address(HOLDER), AbiValue::Bool(true)]),
                &fixed_addr
            ),
            Err(AbiShapeError::Mismatch {
                path: String::from("[1]"),
                problem: Mismatch::Kind {
                    expected: String::from("address"),
                    found: "a bool",
                },
            })
        );
        assert_eq!(
            encode_value(
                &AbiValue::Array(vec![AbiValue::Address(HOLDER)]),
                &fixed_addr
            ),
            Err(AbiShapeError::Mismatch {
                path: String::new(),
                problem: Mismatch::Length {
                    expected: 2,
                    found: 1,
                },
            })
        );
    }
}
