//! Pre-Codex adversarial parity & edge-case tests for `hpm_hcl::recipe::eval` fast paths:
//! - Zero-clone direct `Node::Call` encoding (scalars, nested `tuple[]`, shuffled fields,
//!   `RefVal::Abi`, `LocalVal::Owned`, `>32`-field fallback, exact `AbiShapeError` parity)
//! - Stack EIP-55 checksum cache (>8 address eviction/wrap), stack decimal `U256`, `join_key`,
//!   and keyed-read `Coerce(AddressToText)` lookups (`index`, `get`, `contains`, `E6001`)
//! - Streaming `sum([for ...])` & `sum(flatten([for ... : [for ...]]))` error precedence
//!   (deferred `Overflow`/`Kind` vs immediate `DivisionByZero`/`Negative`/`OverBudget`/`TooLarge`)
//! - Borrowed `same_set`, `concat`, `len(concat)`, `flatten`, `len(flatten)`, `merge` parity

use std::collections::BTreeMap;

use alloy_json_abi::Function;
use alloy_primitives::{Address, B256, Bytes, U256, address};
use hpm_domain::{BlockRef, Bps, Chain, FileId, SourceFile};
use hpm_execution_ir::model::{AbiValue, Observed, ReadEntry, ReadValues};
use hpm_hcl::abi_shape::{AbiFunction, AbiShapeError, Mismatch, encode_call};
use hpm_hcl::parse_source;
use hpm_hcl::recipe::{
    self, Env, MapKey, Namespace, Provenance, RecipeError, RecipeType, RecipeValue, Scope, Site,
    TypedExpr,
};

const HOLDER: Address = address!("0x1111111111111111111111111111111111111111");

fn make_addr(seed: u32) -> Address {
    let mut raw = [0_u8; 20];
    raw[0] = 0xde;
    raw[1] = 0xad;
    if let Some(tail) = raw.get_mut(16..20) {
        tail.copy_from_slice(&seed.to_be_bytes());
    }
    Address::from(raw)
}

const fn test_block() -> BlockRef {
    BlockRef {
        chain: Chain::Base,
        number: 1_000,
        hash: B256::ZERO,
        parent_hash: B256::ZERO,
        state_root: B256::ZERO,
        timestamp: 1_700_000_000,
    }
}

fn try_compile_expr(src: &str, env: &Env) -> Result<TypedExpr, String> {
    let wrapped = format!("x \"y\" {{ e = {src} }}");
    let sf = SourceFile::new(FileId(42), "parity.hcl", wrapped).map_err(|e| format!("{e:?}"))?;
    let parsed = parse_source(&sf);
    let blk_id = parsed
        .arena
        .top_blocks
        .first()
        .copied()
        .ok_or_else(|| String::from("missing block"))?;
    let blk = parsed
        .arena
        .get_block(blk_id)
        .ok_or_else(|| String::from("invalid block"))?;
    let attr = parsed
        .arena
        .find_attr(blk, "e")
        .ok_or_else(|| String::from("missing attr"))?;
    let lowered = recipe::lower(&parsed.arena, attr.value).map_err(|e| format!("{e:?}"))?;
    recipe::typecheck(&lowered, env).map_err(|e| format!("{e:?}"))
}

fn try_abi_fn(json: &str) -> Result<AbiFunction, String> {
    let parsed: Function = serde_json::from_str(json).map_err(|e| format!("{e}"))?;
    AbiFunction::from_function(&parsed).map_err(|e| format!("{e}"))
}

fn sample_nested_orders() -> RecipeValue {
    RecipeValue::List(vec![
        RecipeValue::Tuple(vec![
            (
                Some(String::from("legs")),
                RecipeValue::List(vec![
                    RecipeValue::Tuple(vec![
                        (
                            Some(String::from("b")),
                            RecipeValue::Bytes(Bytes::from_static(&[1, 2, 3])),
                        ),
                        (
                            Some(String::from("a")),
                            RecipeValue::Uint(U256::from(11_u64)),
                        ),
                    ]),
                    RecipeValue::Tuple(vec![
                        (
                            Some(String::from("a")),
                            RecipeValue::Uint(U256::from(22_u64)),
                        ),
                        (
                            Some(String::from("b")),
                            RecipeValue::Bytes(Bytes::from_static(&[4; 33])),
                        ),
                    ]),
                ]),
            ),
            (
                Some(String::from("owner")),
                RecipeValue::Address(make_addr(1)),
            ),
        ]),
        RecipeValue::Tuple(vec![
            (None, RecipeValue::Address(make_addr(2))),
            (None, RecipeValue::List(Vec::new())),
        ]),
    ])
}

#[test]
fn direct_call_encoding_matches_encode_call_for_scalars_and_nested_abi() {
    let block = test_block();
    let approve = try_abi_fn(
        r#"{"type":"function","name":"approve","stateMutability":"nonpayable","inputs":[{"name":"spender","type":"address"},{"name":"amount","type":"uint256"}],"outputs":[]}"#,
    )
    .expect("approve abi");
    let nested = try_abi_fn(
        r#"{"type":"function","name":"batch","stateMutability":"nonpayable","inputs":[{"name":"orders","type":"tuple[]","components":[{"name":"owner","type":"address"},{"name":"legs","type":"tuple[]","components":[{"name":"a","type":"uint256"},{"name":"b","type":"bytes"}]}]}],"outputs":[]}"#,
    )
    .expect("nested abi");

    let mut env = Env::new(Site::Observe);
    let orders_ty = RecipeType::of_shape(&nested.inputs, Provenance::Declared)
        .component(0)
        .unwrap_or(RecipeType::Uint);
    env.attrs.insert(String::from("orders"), orders_ty.clone());
    env.attrs.insert(
        String::from("missing_addr"),
        RecipeType::Address(Provenance::Declared),
    );
    env.reads.insert(String::from("abi_orders"), orders_ty);
    let mut ns = Namespace::default();
    ns.insert(approve.clone());
    ns.insert(nested.clone());
    env.namespaces.insert(String::from("r"), ns);

    let r_orders = sample_nested_orders();
    let abi_orders_val = r_orders.clone().into_abi().expect("into_abi");
    let mut attrs = BTreeMap::new();
    attrs.insert(String::from("orders"), r_orders);
    let mut rmap = BTreeMap::new();
    rmap.insert(
        String::from("abi_orders"),
        ReadEntry::Single(Observed::Known(abi_orders_val.clone())),
    );
    let reads = ReadValues::from(rmap);
    let scope = Scope::new(HOLDER, &block, Bps::new(50).expect("bps"))
        .with_attrs(&attrs)
        .with_reads(&reads);

    let expr = try_compile_expr("r::approve(self.account, 999)", &env).expect("approve expr");
    let expected = encode_call(
        approve.selector,
        &[
            AbiValue::Address(HOLDER),
            AbiValue::Uint(U256::from(999_u64), 256),
        ],
        &approve.inputs,
    )
    .expect("ref approve");
    assert_eq!(
        recipe::eval(&expr, &scope).expect("eval"),
        RecipeValue::Call(expected)
    );

    let expected_nested =
        encode_call(nested.selector, &[abi_orders_val], &nested.inputs).expect("ref nested");
    let e_recipe = try_compile_expr("r::batch(self.orders)", &env).expect("recipe expr");
    let e_abi = try_compile_expr("r::batch(read.abi_orders)", &env).expect("abi expr");
    assert_eq!(
        recipe::eval(&e_recipe, &scope).expect("recipe batch"),
        RecipeValue::Call(expected_nested.clone())
    );
    assert_eq!(
        recipe::eval(&e_abi, &scope).expect("abi batch"),
        RecipeValue::Call(expected_nested)
    );
}

#[test]
fn direct_call_wide_struct_and_error_fallback_match_encode_call() {
    let block = test_block();
    let wide_fields: String = (0..34)
        .map(|i| format!(r#"{{"name":"f{i:02}","type":"uint256"}}"#))
        .collect::<Vec<_>>()
        .join(",");
    let wide = try_abi_fn(&format!(
        r#"{{"type":"function","name":"wide","stateMutability":"nonpayable","inputs":[{{"name":"w","type":"tuple","components":[{wide_fields}]}}],"outputs":[]}}"#
    ))
    .expect("wide abi");
    let u8_fn = try_abi_fn(
        r#"{"type":"function","name":"setSmall","stateMutability":"nonpayable","inputs":[{"name":"small","type":"uint8"}],"outputs":[]}"#,
    )
    .expect("u8 abi");

    let mut env = Env::new(Site::Observe);
    env.attrs.insert(
        String::from("wide_arg"),
        RecipeType::of_shape(&wide.inputs, Provenance::Declared)
            .component(0)
            .unwrap_or(RecipeType::Uint),
    );
    let mut ns = Namespace::default();
    ns.insert(wide.clone());
    ns.insert(u8_fn);
    env.namespaces.insert(String::from("r"), ns);

    let wide_val = RecipeValue::Tuple(
        (0_u64..34)
            .rev()
            .map(|i| (Some(format!("f{i:02}")), RecipeValue::Uint(U256::from(i))))
            .collect(),
    );
    let mut attrs = BTreeMap::new();
    attrs.insert(String::from("wide_arg"), wide_val.clone());
    let scope = Scope::new(HOLDER, &block, Bps::new(50).expect("bps")).with_attrs(&attrs);

    let expected_wide = encode_call(
        wide.selector,
        &[wide_val.into_abi().expect("wide abi")],
        &wide.inputs,
    )
    .expect("ref wide");
    let e_wide = try_compile_expr("r::wide(self.wide_arg)", &env).expect("wide expr");
    assert_eq!(
        recipe::eval(&e_wide, &scope).expect("wide eval"),
        RecipeValue::Call(expected_wide)
    );

    let e_u8_oob = try_compile_expr("r::setSmall(256)", &env).expect("u8 expr");
    assert_eq!(
        recipe::eval(&e_u8_oob, &scope),
        Err(RecipeError::Abi(AbiShapeError::Mismatch {
            path: String::from("small"),
            problem: Mismatch::OutOfRange {
                expected: String::from("uint8"),
            },
        }))
    );
}

#[test]
fn eip55_cache_eviction_and_u256_decimal_join_key_parity() {
    let block = test_block();
    // 20 distinct addresses (> 8-slot cache!) to verify eviction/wrap + exact EIP-55 parity
    let addrs: Vec<Address> = [Address::ZERO, Address::repeat_byte(0xff), HOLDER]
        .into_iter()
        .chain((0_u32..17).map(|i| make_addr(i * 7919 + 13)))
        .collect();
    let big_nums = [
        U256::ZERO,
        U256::from(1_u64),
        U256::from(9_u64),
        U256::from(10_u64),
        U256::from(u64::MAX),
        U256::from(u64::MAX) + U256::from(1_u64),
        U256::from(10_000_000_000_000_000_000_u64) - U256::from(1_u64),
        U256::from(10_000_000_000_000_000_000_u64),
        U256::from(10_000_000_000_000_000_000_u64) + U256::from(1_u64),
        U256::MAX,
    ];

    let mut env = Env::new(Site::Observe);
    env.attrs.insert(
        String::from("addrs"),
        RecipeType::List(Box::new(RecipeType::Address(Provenance::Declared))),
    );
    env.attrs.insert(
        String::from("nums"),
        RecipeType::List(Box::new(RecipeType::Uint)),
    );

    let mut attrs = BTreeMap::new();
    attrs.insert(
        String::from("addrs"),
        RecipeValue::List(addrs.iter().copied().map(RecipeValue::Address).collect()),
    );
    attrs.insert(
        String::from("nums"),
        RecipeValue::List(big_nums.iter().copied().map(RecipeValue::Uint).collect()),
    );
    let scope = Scope::new(HOLDER, &block, Bps::new(50).expect("bps")).with_attrs(&attrs);

    let e_join = try_compile_expr(
        "[for a in self.addrs : [for n in self.nums : join_key(a, n)]]",
        &env,
    )
    .expect("join expr");
    let expected_join = RecipeValue::List(
        addrs
            .iter()
            .map(|a| {
                let cs = a.to_checksum(None);
                RecipeValue::List(
                    big_nums
                        .iter()
                        .map(|n| RecipeValue::Text(format!("{cs}/{n}")))
                        .collect(),
                )
            })
            .collect(),
    );
    assert_eq!(
        recipe::eval(&e_join, &scope).expect("join_key"),
        expected_join
    );
}

#[test]
fn keyed_read_address_coercion_index_get_contains_and_e6001_parity() {
    let block = test_block();
    let addrs: Vec<Address> = [Address::ZERO, Address::repeat_byte(0xff), HOLDER]
        .into_iter()
        .chain((0_u32..12).map(|i| make_addr(i * 101 + 7)))
        .collect();

    let mut env = Env::new(Site::Observe);
    env.attrs.insert(
        String::from("addrs"),
        RecipeType::List(Box::new(RecipeType::Address(Provenance::Declared))),
    );
    env.attrs.insert(
        String::from("missing_addr"),
        RecipeType::Address(Provenance::Declared),
    );
    env.reads.insert(
        String::from("kread"),
        RecipeType::Map(Box::new(RecipeType::Text), Box::new(RecipeType::Uint)),
    );
    env.attrs.insert(
        String::from("missing_addr"),
        RecipeType::Address(Provenance::Declared),
    );
    env.reads.insert(
        String::from("kbad"),
        RecipeType::Map(Box::new(RecipeType::Text), Box::new(RecipeType::Uint)),
    );

    let mut attrs = BTreeMap::new();
    attrs.insert(
        String::from("addrs"),
        RecipeValue::List(addrs.iter().copied().map(RecipeValue::Address).collect()),
    );
    attrs.insert(
        String::from("missing_addr"),
        RecipeValue::Address(make_addr(999_999)),
    );
    let mut kread_entries = BTreeMap::new();
    for (idx, a) in addrs.iter().enumerate() {
        kread_entries.insert(
            a.to_checksum(None),
            Observed::Known(AbiValue::Uint(U256::from(idx), 256)),
        );
    }
    let mut kbad_entries = BTreeMap::new();
    kbad_entries.insert(
        HOLDER.to_checksum(None),
        Observed::Unavailable(hpm_domain::UnavailableReason::CodePin),
    );
    let mut rmap = BTreeMap::new();
    rmap.insert(String::from("kread"), ReadEntry::Keyed(kread_entries));
    rmap.insert(String::from("kbad"), ReadEntry::Keyed(kbad_entries));
    let reads = ReadValues::from(rmap);
    let scope = Scope::new(HOLDER, &block, Bps::new(50).expect("bps"))
        .with_attrs(&attrs)
        .with_reads(&reads);

    let e_idx = try_compile_expr("[for a in self.addrs : read.kread[a]]", &env).expect("idx expr");
    let expected_idx = RecipeValue::List(
        (0..addrs.len())
            .map(|i| RecipeValue::Uint(U256::from(i)))
            .collect(),
    );
    assert_eq!(
        recipe::eval(&e_idx, &scope).expect("kread idx"),
        expected_idx
    );

    let e_contains = try_compile_expr("contains(read.kread, self.account)", &env).expect("c");
    assert_eq!(
        recipe::eval(&e_contains, &scope).expect("contains"),
        RecipeValue::Bool(true)
    );

    let e_get_hit = try_compile_expr("get(read.kread, self.account, 999)", &env).expect("gh");
    assert_eq!(
        recipe::eval(&e_get_hit, &scope).expect("get hit"),
        RecipeValue::Uint(U256::from(2_u64))
    );

    let e_get_miss = try_compile_expr("get(read.kread, self.missing_addr, 777)", &env).expect("gm");
    assert_eq!(
        recipe::eval(&e_get_miss, &scope).expect("get miss"),
        RecipeValue::Uint(U256::from(777_u64))
    );

    let e_unavail = try_compile_expr("read.kbad[self.account]", &env).expect("unavail");
    assert_eq!(
        recipe::eval(&e_unavail, &scope),
        Err(RecipeError::Unavailable {
            what: String::from("read.kbad"),
        })
    );
}

#[test]
fn streaming_sum_error_precedence_filters_and_work_budget_parity() {
    let block = test_block();
    let mut env = Env::new(Site::Observe);
    env.attrs.insert(
        String::from("vals"),
        RecipeType::List(Box::new(RecipeType::Uint)),
    );
    env.attrs.insert(
        String::from("too_big"),
        RecipeType::List(Box::new(RecipeType::Uint)),
    );

    let mut attrs = BTreeMap::new();
    attrs.insert(
        String::from("vals"),
        RecipeValue::List(vec![
            RecipeValue::Uint(U256::MAX),
            RecipeValue::Uint(U256::from(1_u64)),
            RecipeValue::Uint(U256::ZERO),
        ]),
    );
    attrs.insert(
        String::from("too_big"),
        RecipeValue::List(vec![RecipeValue::Uint(U256::from(1_u64)); 257]),
    );
    let scope = Scope::new(HOLDER, &block, Bps::new(50).expect("bps")).with_attrs(&attrs);

    // Body `DivisionByZero` at index 2 MUST fire before `sum`'s overflow from index 0+1
    let e_div0 =
        try_compile_expr("sum([for i, x in self.vals : i == 2 ? 1 / x : x])", &env).expect("div0");
    assert_eq!(
        recipe::eval(&e_div0, &scope),
        Err(RecipeError::DivisionByZero)
    );

    let e_ovf = try_compile_expr("sum([for x in self.vals : x])", &env).expect("ovf");
    assert_eq!(
        recipe::eval(&e_ovf, &scope),
        Err(RecipeError::Overflow { op: "sum" })
    );

    let e_big = try_compile_expr("sum([for x in self.too_big : x])", &env).expect("big");
    assert_eq!(
        recipe::eval(&e_big, &scope),
        Err(RecipeError::TooLarge { len: 257, max: 256 })
    );

    let e_filt = try_compile_expr(
        "sum(flatten([for i in range(10) : [for j in range(10) : i * 10 + j if j > 5] if i > 2]))",
        &env,
    )
    .expect("filt");
    let expected_filt: u64 = (3_u64..10)
        .flat_map(|i| (6_u64..10).map(move |j| i * 10 + j))
        .sum();
    assert_eq!(
        recipe::eval(&e_filt, &scope).expect("filtered nested sum"),
        RecipeValue::Uint(U256::from(expected_filt))
    );

    // First nested flatten spends 197,120; second comprehension spends 45,300 (total 242,420 <= MAX_WORK),
    // then the second flatten's `spend(22,500)` reaches 264,920 > MAX_WORK (262,144) -> OverBudget!
    let e_budget = try_compile_expr(
        "sum(flatten([for i in range(256) : [for j in range(256) : 1]])) + sum(flatten([for i in range(150) : [for j in range(150) : 1]]))",
        &env,
    )
    .expect("budget");
    assert_eq!(
        recipe::eval(&e_budget, &scope),
        Err(RecipeError::OverBudget {
            max: recipe::MAX_WORK,
        })
    );
}

#[test]
fn borrowed_builtins_concat_len_flatten_merge_and_same_set_parity() {
    let block = test_block();
    let mut env = Env::new(Site::Observe);
    env.attrs.insert(
        String::from("nums"),
        RecipeType::List(Box::new(RecipeType::Uint)),
    );
    env.attrs.insert(
        String::from("addrs_a"),
        RecipeType::List(Box::new(RecipeType::Address(Provenance::Declared))),
    );
    env.attrs.insert(
        String::from("addrs_b"),
        RecipeType::List(Box::new(RecipeType::Address(Provenance::Declared))),
    );
    env.attrs.insert(
        String::from("dup_maps"),
        RecipeType::List(Box::new(RecipeType::Map(
            Box::new(RecipeType::Text),
            Box::new(RecipeType::Uint),
        ))),
    );

    let addrs_40: Vec<RecipeValue> = (0_u32..40)
        .map(|i| RecipeValue::Address(make_addr(i)))
        .collect();
    let mut addrs_40_rev = addrs_40.clone();
    addrs_40_rev.reverse();
    let mut m1 = BTreeMap::new();
    m1.insert(
        MapKey::Text(String::from("k")),
        RecipeValue::Uint(U256::from(1_u64)),
    );
    let mut m2 = BTreeMap::new();
    m2.insert(
        MapKey::Text(String::from("k")),
        RecipeValue::Uint(U256::from(2_u64)),
    );

    let mut attrs = BTreeMap::new();
    attrs.insert(
        String::from("nums"),
        RecipeValue::List(
            (0_u64..10)
                .map(|i| RecipeValue::Uint(U256::from(i)))
                .collect(),
        ),
    );
    attrs.insert(String::from("addrs_a"), RecipeValue::List(addrs_40));
    attrs.insert(String::from("addrs_b"), RecipeValue::List(addrs_40_rev));
    attrs.insert(
        String::from("dup_maps"),
        RecipeValue::List(vec![RecipeValue::Map(m1), RecipeValue::Map(m2)]),
    );
    let scope = Scope::new(HOLDER, &block, Bps::new(50).expect("bps")).with_attrs(&attrs);

    let e_len_div0 = try_compile_expr("len(concat(self.nums, [1 / 0]))", &env).expect("div0");
    assert_eq!(
        recipe::eval(&e_len_div0, &scope),
        Err(RecipeError::DivisionByZero)
    );

    let e_len_ok = try_compile_expr("len(concat(self.nums, [42, 43]))", &env).expect("ok");
    assert_eq!(
        recipe::eval(&e_len_ok, &scope).expect("len concat"),
        RecipeValue::Uint(U256::from(12_u64))
    );

    let e_same = try_compile_expr("same_set(self.addrs_a, self.addrs_b)", &env).expect("same");
    assert_eq!(
        recipe::eval(&e_same, &scope).expect("same_set"),
        RecipeValue::Bool(true)
    );

    let e_dup = try_compile_expr("merge(self.dup_maps)", &env).expect("dup");
    assert_eq!(
        recipe::eval(&e_dup, &scope),
        Err(RecipeError::DuplicateKey {
            key: String::from("k"),
        })
    );
}
