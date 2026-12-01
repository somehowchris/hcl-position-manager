//! ABI shapes as data (design §4.2 "Executables and approval").
//!
//! `hpm-hcl` builds an [`AbiShape`] from manifest ABI parameters and converts it to a dynamic
//! Solidity type itself; the model only carries it, because `ReadTemplate` needs it and
//! `hpm-execution-ir` cannot depend on `hpm-hcl`.

use serde::{Deserialize, Serialize};

/// The shape of an ABI value.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Solidity ABI type constructors"
)]
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AbiShape {
    /// A scalar.
    Scalar(AbiScalar),
    /// A tuple, with each component's name if the ABI gives one.
    Tuple(Vec<(Option<String>, Self)>),
    /// A dynamic array `T[]`.
    Array(Box<Self>),
    /// A fixed array `T[N]`.
    FixedArray(Box<Self>, u16),
}

/// A scalar ABI type.
#[expect(clippy::exhaustive_enums, reason = "closed Solidity ABI scalar types")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AbiScalar {
    /// `bool`.
    Bool,
    /// `uintN`, by bit width.
    Uint(u16),
    /// `intN`, by bit width.
    Int(u16),
    /// `address`.
    Address,
    /// `bytesN`, by byte width.
    FixedBytes(u8),
    /// `bytes`.
    Bytes,
    /// `string`.
    String,
}

#[cfg(test)]
pub(in crate::model) mod tests {
    use proptest::collection::vec;
    use proptest::option;
    use proptest::prelude::*;

    use super::*;
    use crate::model::json::{refuses, round_trip};

    pub(in crate::model) fn abi_shape() -> impl Strategy<Value = AbiShape> {
        let scalar = prop_oneof![
            Just(AbiScalar::Bool),
            any::<u16>().prop_map(AbiScalar::Uint),
            any::<u16>().prop_map(AbiScalar::Int),
            Just(AbiScalar::Address),
            any::<u8>().prop_map(AbiScalar::FixedBytes),
            Just(AbiScalar::Bytes),
            Just(AbiScalar::String),
        ]
        .prop_map(AbiShape::Scalar);
        scalar.prop_recursive(3, 12, 3, |inner| {
            prop_oneof![
                vec((option::of("[a-z]{1,6}"), inner.clone()), 0..3).prop_map(AbiShape::Tuple),
                inner
                    .clone()
                    .prop_map(|shape| AbiShape::Array(Box::new(shape))),
                (inner, any::<u16>())
                    .prop_map(|(shape, len)| AbiShape::FixedArray(Box::new(shape), len)),
            ]
        })
    }

    proptest! {
        #[test]
        fn model_abi_shape_round_trips(shape in abi_shape()) {
            prop_assert_eq!(round_trip(&shape), shape);
        }
    }

    #[test]
    fn model_abi_shape_json_form() {
        let shape = AbiShape::Tuple(vec![
            (Some("tick".into()), AbiShape::Scalar(AbiScalar::Int(24))),
            (
                None,
                AbiShape::Array(Box::new(AbiShape::Scalar(AbiScalar::Address))),
            ),
        ]);
        assert_eq!(
            serde_json::to_string(&shape).expect("serialises"),
            r#"{"tuple":[["tick",{"scalar":{"int":24}}],[null,{"array":{"scalar":"address"}}]]}"#
        );
        assert!(refuses::<AbiShape>(r#"{"scalar":"uint"}"#));
    }
}
