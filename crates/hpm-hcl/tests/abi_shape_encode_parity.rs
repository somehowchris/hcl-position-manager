//! Adversarial differential oracle & edge-case parity tests for `hpm_hcl::abi_shape`
//! (`encode_call`, `encode_value`, `decode_outputs`, `project_shape`, `project_value`).

use alloy_dyn_abi::DynSolValue;
use alloy_json_abi::Function;
use alloy_primitives::{Address, B256, Bytes, I256, U256};
use hpm_execution_ir::model::{AbiScalar, AbiShape, AbiValue};
use hpm_hcl::abi_shape::{
    AbiFunction, AbiShapeError, Mismatch, ShapeDefect, decode_outputs, encode_call, encode_value,
    project_shape, project_value,
};

fn reference_encode_call(
    selector: [u8; 4],
    args: &[AbiValue],
    inputs: &AbiShape,
) -> Result<Bytes, AbiShapeError> {
    let AbiShape::Tuple(params) = inputs else {
        return Err(AbiShapeError::InvalidShape(ShapeDefect::NotASequence));
    };
    let mut encoded = Vec::with_capacity(params.len());
    for ((_, shape), arg) in params.iter().zip(args) {
        encoded.push(encode_value(arg, shape)?);
    }
    let body = DynSolValue::Tuple(encoded).abi_encode_params();
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&selector);
    out.extend_from_slice(&body);
    Ok(Bytes::from(out))
}

fn addr(tag: u8) -> Address {
    let mut raw = [0_u8; 20];
    raw[0] = 0xca;
    raw[19] = tag;
    Address::from(raw)
}

fn i256(val: i64) -> I256 {
    I256::try_from(val).unwrap_or(I256::ZERO)
}

fn static_scalar_fixture() -> (AbiShape, Vec<AbiValue>, [u8; 32]) {
    let params = AbiShape::Tuple(vec![
        (
            Some(String::from("flag")),
            AbiShape::Scalar(AbiScalar::Bool),
        ),
        (None, AbiShape::Scalar(AbiScalar::Address)),
        (
            Some(String::from("u8v")),
            AbiShape::Scalar(AbiScalar::Uint(8)),
        ),
        (
            Some(String::from("i8min")),
            AbiShape::Scalar(AbiScalar::Int(8)),
        ),
        (
            Some(String::from("i8max")),
            AbiShape::Scalar(AbiScalar::Int(8)),
        ),
        (
            Some(String::from("fb4")),
            AbiShape::Scalar(AbiScalar::FixedBytes(4)),
        ),
        (
            Some(String::from("u256v")),
            AbiShape::Scalar(AbiScalar::Uint(256)),
        ),
        (
            Some(String::from("i256min")),
            AbiShape::Scalar(AbiScalar::Int(256)),
        ),
    ]);
    let mut fb4 = [0_u8; 32];
    fb4[0..4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let args = vec![
        AbiValue::Bool(true),
        AbiValue::Address(addr(7)),
        AbiValue::Uint(U256::from(255_u64), 8),
        AbiValue::Int(i256(-128), 8),
        AbiValue::Int(i256(127), 8),
        AbiValue::FixedBytes(B256::from(fb4), 4),
        AbiValue::Uint(U256::MAX, 256),
        AbiValue::Int(I256::MIN, 256),
    ];
    (params, args, fb4)
}

fn replace_at(mut args: Vec<AbiValue>, idx: usize, val: AbiValue) -> Vec<AbiValue> {
    if let Some(slot) = args.get_mut(idx) {
        *slot = val;
    }
    args
}

#[test]
fn static_scalar_fast_path_matches_reference() {
    let selector = [0x09, 0x5e, 0xa7, 0xb3];
    let empty_shape = AbiShape::Tuple(Vec::new());

    let empty = encode_call(selector, &[], &empty_shape).expect("empty call");
    assert_eq!(empty.as_ref(), &selector);

    let err = encode_call(selector, &[AbiValue::Bool(true)], &empty_shape).expect_err("extra arg");
    assert_eq!(
        err,
        AbiShapeError::Mismatch {
            path: String::new(),
            problem: Mismatch::Length {
                expected: 0,
                found: 1,
            },
        }
    );

    let (params, args, _) = static_scalar_fixture();
    let actual = encode_call(selector, &args, &params).expect("valid static scalars");
    let expected = reference_encode_call(selector, &args, &params).expect("ref");
    assert_eq!(actual, expected);
    let body = actual.get(4..).expect("selector prefix");
    let decoded = decode_outputs(body, &params).expect("roundtrip");
    assert!(matches!(decoded, AbiValue::Tuple(_)));
    if let AbiValue::Tuple(decoded_fields) = decoded {
        let decoded_vals: Vec<AbiValue> = decoded_fields.into_iter().map(|(_, v)| v).collect();
        assert_eq!(decoded_vals, args);
    }
}

#[test]
fn static_scalar_fast_path_error_precedence() {
    let selector = [0x09, 0x5e, 0xa7, 0xb3];

    let bad_params = AbiShape::Tuple(vec![
        (
            Some(String::from("ok")),
            AbiShape::Scalar(AbiScalar::Uint(256)),
        ),
        (
            Some(String::from("bad")),
            AbiShape::Scalar(AbiScalar::Uint(0)),
        ),
    ]);
    assert_eq!(
        encode_call(selector, &[], &bad_params),
        Err(AbiShapeError::InvalidShape(ShapeDefect::IntWidth(0)))
    );

    let bad_mixed = AbiShape::Tuple(vec![
        (
            Some(String::from("bad")),
            AbiShape::Scalar(AbiScalar::FixedBytes(33)),
        ),
        (
            Some(String::from("dyn")),
            AbiShape::Scalar(AbiScalar::Bytes),
        ),
    ]);
    assert_eq!(
        encode_call(selector, &[], &bad_mixed),
        Err(AbiShapeError::InvalidShape(ShapeDefect::FixedBytesWidth(
            33
        )))
    );
}

#[test]
fn static_scalar_fast_path_bounds_and_paths() {
    let selector = [0x09, 0x5e, 0xa7, 0xb3];
    let (params, args, fb4) = static_scalar_fixture();
    assert_eq!(
        encode_call(
            selector,
            &replace_at(args.clone(), 2, AbiValue::Uint(U256::from(256_u64), 16)),
            &params
        ),
        Err(AbiShapeError::Mismatch {
            path: String::from("u8v"),
            problem: Mismatch::OutOfRange {
                expected: String::from("uint8"),
            },
        })
    );
    assert_eq!(
        encode_call(
            selector,
            &replace_at(args.clone(), 3, AbiValue::Int(i256(-129), 16)),
            &params
        ),
        Err(AbiShapeError::Mismatch {
            path: String::from("i8min"),
            problem: Mismatch::OutOfRange {
                expected: String::from("int8"),
            },
        })
    );
    assert_eq!(
        encode_call(
            selector,
            &replace_at(args.clone(), 4, AbiValue::Int(i256(128), 16)),
            &params
        ),
        Err(AbiShapeError::Mismatch {
            path: String::from("i8max"),
            problem: Mismatch::OutOfRange {
                expected: String::from("int8"),
            },
        })
    );

    let mut dirty_fb = fb4;
    dirty_fb[4] = 1;
    assert_eq!(
        encode_call(
            selector,
            &replace_at(
                args.clone(),
                5,
                AbiValue::FixedBytes(B256::from(dirty_fb), 4)
            ),
            &params
        ),
        Err(AbiShapeError::Mismatch {
            path: String::from("fb4"),
            problem: Mismatch::OutOfRange {
                expected: String::from("bytes4"),
            },
        })
    );

    assert_eq!(
        encode_call(
            selector,
            &replace_at(args, 1, AbiValue::Bool(false)),
            &params
        ),
        Err(AbiShapeError::Mismatch {
            path: String::from("[1]"),
            problem: Mismatch::Kind {
                expected: String::from("address"),
                found: "a bool",
            },
        })
    );
}

fn make_nested_item(order: usize, id: u8) -> AbiValue {
    let fx = (
        Some(String::from("x")),
        AbiValue::Uint(U256::from(u64::from(id)), 256),
    );
    let fy = (
        Some(String::from("y")),
        AbiValue::Bytes(Bytes::from(vec![id; usize::from(id % 67)])),
    );
    let fz = (Some(String::from("z")), AbiValue::Address(addr(id)));
    match order {
        0 => AbiValue::Tuple(vec![fz, fy, fx]),
        1 => AbiValue::Tuple(vec![fy, fx, fz]),
        2 => AbiValue::Tuple(vec![(None, fx.1), (None, fy.1), (None, fz.1)]),
        _ => AbiValue::Tuple(vec![fx, fy, fz]),
    }
}

#[test]
fn tuple_array_mid_stream_permutation_changes_and_nested_rle_match_reference() {
    let json = r#"{
        "type": "function", "name": "complex", "stateMutability": "nonpayable",
        "inputs": [{
            "name": "batches", "type": "tuple[]", "components": [
                { "name": "hdr", "type": "tuple", "components": [
                    { "name": "a", "type": "address" },
                    { "name": "b", "type": "uint256" }
                ] },
                { "name": "items", "type": "tuple[]", "components": [
                    { "name": "x", "type": "uint256" },
                    { "name": "y", "type": "bytes" },
                    { "name": "z", "type": "address" }
                ] }
            ]
        }],
        "outputs": []
    }"#;
    let abi_fn = AbiFunction::from_function(&serde_json::from_str::<Function>(json).expect("fn"))
        .expect("abi");

    let batches = vec![
        // Named outer + positional inner (PENDING_ORDER vs POSITIONAL_ORDER) + mid-array flips
        AbiValue::Tuple(vec![
            (
                Some(String::from("items")),
                AbiValue::Array(vec![
                    make_nested_item(0, 0),
                    make_nested_item(0, 1),
                    make_nested_item(1, 31),
                    make_nested_item(1, 32),
                    make_nested_item(2, 33),
                    make_nested_item(0, 63),
                    make_nested_item(3, 64),
                    make_nested_item(1, 65),
                ]),
            ),
            (
                Some(String::from("hdr")),
                AbiValue::Tuple(vec![
                    (None, AbiValue::Address(addr(10))),
                    (None, AbiValue::Uint(U256::from(100_u64), 256)),
                ]),
            ),
        ]),
        // Positional outer + reversed named inner
        AbiValue::Tuple(vec![
            (
                None,
                AbiValue::Tuple(vec![
                    (
                        Some(String::from("b")),
                        AbiValue::Uint(U256::from(200_u64), 256),
                    ),
                    (Some(String::from("a")), AbiValue::Address(addr(20))),
                ]),
            ),
            (
                None,
                AbiValue::Array(vec![
                    make_nested_item(0, 5),
                    make_nested_item(0, 6),
                    make_nested_item(1, 7),
                ]),
            ),
        ]),
        // Cached outer + cached inner + empty nested dynamic array
        AbiValue::Tuple(vec![
            (Some(String::from("items")), AbiValue::Array(Vec::new())),
            (
                Some(String::from("hdr")),
                AbiValue::Tuple(vec![
                    (
                        Some(String::from("b")),
                        AbiValue::Uint(U256::from(300_u64), 256),
                    ),
                    (Some(String::from("a")), AbiValue::Address(addr(30))),
                ]),
            ),
        ]),
        // In-order named outer & inner
        AbiValue::Tuple(vec![
            (
                Some(String::from("hdr")),
                AbiValue::Tuple(vec![
                    (Some(String::from("a")), AbiValue::Address(addr(40))),
                    (
                        Some(String::from("b")),
                        AbiValue::Uint(U256::from(400_u64), 256),
                    ),
                ]),
            ),
            (
                Some(String::from("items")),
                AbiValue::Array(vec![make_nested_item(2, 9), make_nested_item(3, 10)]),
            ),
        ]),
    ];

    let args = vec![AbiValue::Array(batches)];
    let actual = encode_call(abi_fn.selector, &args, &abi_fn.inputs).expect("encode_call");
    let expected = reference_encode_call(abi_fn.selector, &args, &abi_fn.inputs).expect("ref");
    assert_eq!(actual, expected);
}

#[test]
fn stack_32_and_heap_33_field_boundary_matches_reference() {
    for width in [32_usize, 33_usize, 40_usize] {
        let components: Vec<(Option<String>, AbiShape)> = (0..width)
            .map(|i| {
                let shape = if i % 4 == 0 {
                    AbiShape::Scalar(AbiScalar::Bytes)
                } else {
                    AbiShape::Scalar(AbiScalar::Uint(256))
                };
                (Some(format!("f{i:02}")), shape)
            })
            .collect();
        let params = AbiShape::Tuple(vec![(
            Some(String::from("wide")),
            AbiShape::Tuple(components),
        )]);

        let mut fields: Vec<(Option<String>, AbiValue)> = (0..width)
            .rev()
            .map(|i| {
                let val = if i % 4 == 0 {
                    AbiValue::Bytes(Bytes::from(vec![u8::try_from(i).unwrap_or(0); (i % 5) + 1]))
                } else {
                    AbiValue::Uint(U256::from(i), 256)
                };
                (Some(format!("f{i:02}")), val)
            })
            .collect();

        let args = vec![AbiValue::Tuple(fields.clone())];
        let actual = encode_call([1, 2, 3, 4], &args, &params).expect("wide encode");
        let expected = reference_encode_call([1, 2, 3, 4], &args, &params).expect("wide ref");
        assert_eq!(actual, expected, "width={width}");

        // Multiple extra fields -> MUST report lexicographically smallest extra field name
        let mut with_extras = fields.clone();
        with_extras.push((
            Some(String::from("zz_extra")),
            AbiValue::Uint(U256::ZERO, 256),
        ));
        with_extras.push((
            Some(String::from("aa_extra")),
            AbiValue::Uint(U256::ZERO, 256),
        ));
        with_extras.push((
            Some(String::from("mm_extra")),
            AbiValue::Uint(U256::ZERO, 256),
        ));
        assert_eq!(
            encode_call([1, 2, 3, 4], &[AbiValue::Tuple(with_extras)], &params),
            Err(AbiShapeError::Mismatch {
                path: String::from("wide"),
                problem: Mismatch::ExtraField(String::from("aa_extra")),
            }),
            "width={width}"
        );

        let mut with_dup = fields.clone();
        if let Some((name, _)) = with_dup.first_mut() {
            *name = Some(String::from("f00"));
        }
        assert_eq!(
            encode_call([1, 2, 3, 4], &[AbiValue::Tuple(with_dup)], &params),
            Err(AbiShapeError::Mismatch {
                path: String::from("wide"),
                problem: Mismatch::MixedFields,
            }),
            "width={width}"
        );

        let mut with_unnamed = fields.clone();
        if let Some((name, _)) = with_unnamed.get_mut(width / 2) {
            *name = None;
        }
        assert_eq!(
            encode_call([1, 2, 3, 4], &[AbiValue::Tuple(with_unnamed)], &params),
            Err(AbiShapeError::Mismatch {
                path: String::from("wide"),
                problem: Mismatch::MixedFields,
            }),
            "width={width}"
        );

        fields.remove(0);
        assert_eq!(
            encode_call([1, 2, 3, 4], &[AbiValue::Tuple(fields)], &params),
            Err(AbiShapeError::Mismatch {
                path: String::from("wide"),
                problem: Mismatch::MissingField(format!("f{:02}", width - 1)),
            }),
            "width={width}"
        );
    }
}

#[test]
fn duplicate_and_unnamed_shape_component_errors_match_reference() {
    let dup_shape_params = AbiShape::Tuple(vec![(
        Some(String::from("t")),
        AbiShape::Tuple(vec![
            (
                Some(String::from("dup")),
                AbiShape::Scalar(AbiScalar::Uint(256)),
            ),
            (
                Some(String::from("dup")),
                AbiShape::Scalar(AbiScalar::Uint(256)),
            ),
        ]),
    )]);
    let dup_val = vec![AbiValue::Tuple(vec![
        (
            Some(String::from("other")),
            AbiValue::Uint(U256::from(2_u64), 256),
        ),
        (
            Some(String::from("dup")),
            AbiValue::Uint(U256::from(1_u64), 256),
        ),
    ])];
    assert_eq!(
        encode_call([1, 2, 3, 4], &dup_val, &dup_shape_params),
        Err(AbiShapeError::Mismatch {
            path: String::from("t"),
            problem: Mismatch::MissingField(String::from("dup")),
        })
    );

    let unnamed_comp_params = AbiShape::Tuple(vec![(
        Some(String::from("t")),
        AbiShape::Tuple(vec![
            (
                Some(String::from("a")),
                AbiShape::Scalar(AbiScalar::Uint(256)),
            ),
            (None, AbiShape::Scalar(AbiScalar::Uint(256))),
        ]),
    )]);
    let named_val = vec![AbiValue::Tuple(vec![
        (
            Some(String::from("b")),
            AbiValue::Uint(U256::from(2_u64), 256),
        ),
        (
            Some(String::from("a")),
            AbiValue::Uint(U256::from(1_u64), 256),
        ),
    ])];
    assert_eq!(
        encode_call([1, 2, 3, 4], &named_val, &unnamed_comp_params),
        Err(AbiShapeError::Mismatch {
            path: String::from("t"),
            problem: Mismatch::UnnamedComponent(1),
        })
    );
}

#[test]
fn deep_projection_path_exceeding_smallvec_inline_capacity_works() {
    let mut shape = AbiShape::Scalar(AbiScalar::Uint(256));
    let mut value = AbiValue::Uint(U256::from(42_u64), 256);
    for depth in (0..10).rev() {
        let name = format!("n{depth}");
        shape = AbiShape::Tuple(vec![(Some(name.clone()), shape)]);
        value = AbiValue::Tuple(vec![(Some(name), value)]);
    }
    let path = "n0.n1.n2.n3.n4.n5.n6.n7.n8.n9";
    assert_eq!(
        project_shape(&shape, path).expect("project_shape"),
        &AbiShape::Scalar(AbiScalar::Uint(256))
    );
    assert_eq!(
        project_value(&value, path).expect("project_value"),
        &AbiValue::Uint(U256::from(42_u64), 256)
    );
}
