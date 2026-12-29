//! Resource specs: the data part of a provider `resource` block that `hpm-flow` needs to diff
//! and plan without reading HCL (design §4.2 "Resource specs").
//!
//! Every yes/no property is a two-variant enum, so a spec can never hold an ambiguous `bool`.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::U256;
use hpm_domain::{Bps, Chain, ResourceTypeRef};
use serde::{Deserialize, Serialize};

use super::{AttrName, serde_pairs};

/// Specs of every resource a strategy's providers declare, by type.
///
/// The key is a struct, which `serde_json` cannot write as an object key: every field of this
/// type needs `#[serde(with = "serde_pairs")]`, or serialising it fails at run time with "key
/// must be a string".
pub type ResourceSpecs = BTreeMap<ResourceTypeRef, ResourceSpec>;

/// The plan-relevant declaration of one provider resource.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceSpec {
    /// The resource this spec describes.
    pub type_ref: ResourceTypeRef,
    /// How an instance's on-chain identity is obtained.
    pub identity: IdentityKind,
    /// Whether instances are fungible balances or individual tokens.
    pub fungibility: Fungibility,
    /// Chains the resource is available on.
    pub chains: BTreeSet<Chain>,
    /// Schema attributes by name.
    #[serde(deserialize_with = "serde_pairs::unique_object::deserialize")]
    pub attrs: BTreeMap<AttrName, AttrSpec>,
    /// Actions the resource declares.
    pub transitions: BTreeSet<TransitionKey>,
    /// Attributes each action leaves to be updated next.
    #[serde(with = "serde_pairs")]
    pub followed_by: BTreeMap<TransitionKey, Vec<AttrName>>,
    /// What removing a position does.
    pub destroy: DestroyMode,
    /// Whether the resource declares `absorbs` (its value is per instance).
    pub absorbs: AbsorbsDecl,
    /// Whether `observe.discover` exists (required for a bound resource with `create`, DD-40).
    pub discovery: Discovery,
    /// Whether the schema accepts `initial`.
    pub initial: InitialPolicy,
    /// How `initial` funding is split.
    pub funding: FundingMode,
}

/// Whether instances are fungible balances or individual tokens.
#[expect(clippy::exhaustive_enums, reason = "a resource is fungible or not")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fungibility {
    /// A balance: whole-balance rules apply.
    Fungible,
    /// An individual token (for example an ERC-721 position).
    NonFungible,
}

/// Whether a resource declares `absorbs`.
#[expect(clippy::exhaustive_enums, reason = "absorbs is declared or not")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbsorbsDecl {
    /// Declared; the absorbed asset is evaluated per instance.
    Declared,
    /// Not declared: the resource cannot receive distributed proceeds.
    Undeclared,
}

/// Whether a resource declares `observe.discover`.
#[expect(clippy::exhaustive_enums, reason = "discover is declared or not")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Discovery {
    /// Declared.
    Declared,
    /// Not declared.
    Absent,
}

/// Whether a resource schema accepts `initial`.
#[expect(clippy::exhaustive_enums, reason = "initial is accepted or not")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InitialPolicy {
    /// The schema declares `initial`.
    Accepted,
    /// It does not (`E1207`).
    Refused,
}

/// How a resource's `initial` funding is split.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed funding grammar (design §3.3)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FundingMode {
    /// One asset funds the position.
    Single,
    /// A concentrated-liquidity pair, split at the pinned price (DD-21).
    ClmmPair,
}

/// How an instance's on-chain identity is obtained.
#[expect(clippy::exhaustive_enums, reason = "identity is derived or bound")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityKind {
    /// Derived from identity attributes (for example a vault and the holder).
    Derived,
    /// Bound to an id minted by `create` or imported (for example an NFT id).
    Bound,
}

/// Declaration of one schema attribute.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttrSpec {
    /// What the attribute is for.
    pub role: AttrRole,
    /// How it is compared with the observation.
    pub kind: AttrKind,
    /// Whether a position must declare it.
    pub required: bool,
}

/// What a schema attribute is for.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed attribute roles (design §3.3)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttrRole {
    /// Part of the instance's identity; a change replaces the instance.
    Identity,
    /// A target the engine converges to.
    Target,
    /// Owned by a policy.
    Policy,
}

/// Smallest change worth a transaction for a quantity attribute.
///
/// Multi-asset providers (e.g. `aave_v3.supply` with `min_change = "1"`) declare thresholds in
/// decimal token units before any strategy asset is known; unitless share/liquidity quantities
/// declare raw smallest units. [`MinChange::resolve`] scales decimal thresholds against the
/// position's asset decimals so `"1"` means `10^6` on 6-decimal USDC and `10^18` on 18-decimal
/// WETH.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed minimum-change representation: raw smallest units or decimal token units"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum MinChange {
    /// Already in smallest units (unitless shares, liquidity, or pre-scaled tests).
    Raw(U256),
    /// Decimal token quantity (`mantissa / 10^scale`) resolved against the position's asset
    /// decimals.
    Decimal {
        /// Unscaled non-negative decimal integer digits (`"0.5"` -> `mantissa = 5, scale = 1`).
        mantissa: U256,
        /// Number of fractional digits (`"1"` -> `0`, `"0.5"` -> `1`).
        scale: u8,
    },
}

impl MinChange {
    /// Zero minimum change (no floor beyond tolerance).
    pub const ZERO: Self = Self::Raw(U256::ZERO);

    /// Strictly parses an unsigned decimal token string (e.g. `"1"`, `"0.5"`, `"100.25"`) into a
    /// normalized [`MinChange::Decimal`]. Rejects empty strings, signs, leading/trailing dots
    /// (`".5"`, `"10."`), non-digits, excessive fractional precision (`> 77`), and `U256` overflow.
    ///
    /// # Errors
    ///
    /// Returns a static error description when `raw` is not a valid non-negative decimal string.
    pub fn parse_decimal(raw: &str) -> Result<Self, &'static str> {
        let bytes = raw.as_bytes();
        if bytes.is_empty() {
            return Err("min_change must be a non-empty decimal string");
        }
        // Single-pass zero-allocation `u64` fast path for common inputs:
        // up to 19 integer digits or up to 20 bytes containing `.` (<= 19 digits) strictly
        // fits in `u64` (`10^19 - 1 < u64::MAX`).
        if bytes.len() <= 20
            && let Some(res) = parse_decimal_u64_fast(bytes)
        {
            return res;
        }
        parse_decimal_wide(raw)
    }

    /// Resolves this threshold into smallest token units using the asset's `decimals`.
    ///
    /// Returns `None` if a [`MinChange::Decimal`] requires asset decimals that were not supplied
    /// or if scaling overflows `U256`. Non-zero decimal values finer than `10^-decimals` round up
    /// to `1` smallest unit so a positive threshold never silently collapses to zero.
    #[must_use]
    #[inline]
    pub fn resolve(self, decimals: Option<u8>) -> Option<U256> {
        match self {
            Self::Raw(raw) => Some(raw),
            Self::Decimal { mantissa, scale } => {
                let [l0, l1, l2, l3] = *mantissa.as_limbs();
                if (l0 | l1 | l2 | l3) == 0 {
                    return Some(U256::ZERO);
                }
                let decimals = decimals?;
                if decimals >= scale {
                    let shift = decimals.wrapping_sub(scale);
                    if shift == 0 {
                        return Some(mantissa);
                    }
                    // `u64::MAX * 10^19 < u128::MAX`, so widening `u64 * u64 -> u128` is
                    // strictly overflow-free and compiles to a single hardware `mul`.
                    if (l1 | l2 | l3) == 0
                        && let Some(&factor) = POW10_U64.get(usize::from(shift))
                    {
                        return Some(U256::from(u128::from(l0).wrapping_mul(u128::from(factor))));
                    }
                    let factor = pow10_u256(shift)?;
                    mantissa.checked_mul(factor)
                } else {
                    let shift = scale.wrapping_sub(decimals);
                    if (l1 | l2 | l3) == 0
                        && let Some(&divisor) = POW10_U64.get(usize::from(shift))
                    {
                        let quot = l0.checked_div(divisor)?;
                        let rem = l0.checked_rem(divisor)?;
                        return if rem == 0 {
                            Some(U256::from(quot))
                        } else {
                            quot.checked_add(1).map(U256::from)
                        };
                    }
                    let divisor = pow10_u256(shift)?;
                    let (quot, rem) = mantissa.div_rem(divisor);
                    if rem.is_zero() {
                        Some(quot)
                    } else {
                        quot.checked_add(U256::from(1_u8))
                    }
                }
            }
        }
    }
}

/// Precomputed `10^k` in `u64` for `k in 0..=19`.
#[expect(
    clippy::indexing_slicing,
    reason = "compile-time table builder loops strictly over i < 20"
)]
const POW10_U64: [u64; 20] = {
    let mut table = [0_u64; 20];
    let mut acc = 1_u64;
    let mut i = 0_usize;
    while i < 20 {
        table[i] = acc;
        if i < 19 {
            acc = acc.wrapping_mul(10);
        }
        i = i.wrapping_add(1);
    }
    table
};

/// Computes `10 * limb + carry` (`carry <= 9`) as `(low_u64, carry_out)` with zero `as` casts.
const fn mul_u64_by_10_with_carry(limb: u64, carry: u64) -> (u64, u64) {
    let (sh3, c3) = (limb << 3, limb >> 61);
    let (sh1, c1) = (limb << 1, limb >> 63);
    let (s1, o1) = sh3.overflowing_add(sh1);
    let (lo, o2) = s1.overflowing_add(carry);
    let hi = c3
        .wrapping_add(c1)
        .wrapping_add(if o1 { 1 } else { 0 })
        .wrapping_add(if o2 { 1 } else { 0 });
    (lo, hi)
}

/// Precomputed `10^k` in `U256` for `k in 0..=77` (exact O(1) lookup, zero runtime multiplication).
#[expect(
    clippy::indexing_slicing,
    reason = "compile-time table builder loops strictly over i < 78"
)]
const POW10_U256: [U256; 78] = {
    let mut table = [U256::ZERO; 78];
    let mut l0 = 1_u64;
    let mut l1 = 0_u64;
    let mut l2 = 0_u64;
    let mut l3 = 0_u64;
    let mut i = 0_usize;
    while i < 78 {
        table[i] = U256::from_limbs([l0, l1, l2, l3]);
        if i < 77 {
            let (n0, c0) = mul_u64_by_10_with_carry(l0, 0);
            let (n1, c1) = mul_u64_by_10_with_carry(l1, c0);
            let (n2, c2) = mul_u64_by_10_with_carry(l2, c1);
            let (n3, _) = mul_u64_by_10_with_carry(l3, c2);
            l0 = n0;
            l1 = n1;
            l2 = n2;
            l3 = n3;
        }
        i = i.wrapping_add(1);
    }
    table
};

/// Single-pass zero-allocation parser for `bytes.len() <= 20` (`<= 19` decimal digits).
///
/// Returns `None` on a 20-digit integer (may exceed `u64::MAX`) or any non-digit / non-dot byte
/// so [`parse_decimal_wide`] preserves exact dot-vs-character error precedence.
#[inline]
fn parse_decimal_u64_fast(bytes: &[u8]) -> Option<Result<MinChange, &'static str>> {
    let mut acc = 0_u64;
    let mut idx = 0_usize;
    let len = bytes.len();

    while let Some(&b) = bytes.get(idx) {
        let d = b.wrapping_sub(b'0');
        if d <= 9 {
            if idx == 19 {
                return None;
            }
            acc = acc.wrapping_mul(10).wrapping_add(u64::from(d));
            idx = idx.wrapping_add(1);
        } else if b == b'.' {
            break;
        } else {
            return None;
        }
    }

    if idx == len {
        return Some(Ok(MinChange::Decimal {
            mantissa: U256::from(acc),
            scale: 0,
        }));
    }

    // `bytes[idx] == b'.'`: require digits on both sides.
    let frac_start = idx.wrapping_add(1);
    if idx == 0 || frac_start == len {
        return Some(Err(
            "min_change decimal requires digits on both sides of `.`",
        ));
    }

    // Single branch-light pass over fractional bytes: accumulate digits and snapshot
    // `(last_nz_acc, last_nz_scale)` on every non-zero digit so trailing zeros are trimmed
    // in O(1) with zero second pass and zero extra lookup table reads.
    let mut last_nz_acc = acc;
    let mut last_nz_scale = 0_u8;
    let mut frac_len = 0_u8;
    let mut f = frac_start;
    while let Some(&b) = bytes.get(f) {
        let d = b.wrapping_sub(b'0');
        if d <= 9 {
            acc = acc.wrapping_mul(10).wrapping_add(u64::from(d));
            frac_len = frac_len.wrapping_add(1);
            if d != 0 {
                last_nz_acc = acc;
                last_nz_scale = frac_len;
            }
            f = f.wrapping_add(1);
        } else if b == b'.' {
            return Some(Err(
                "min_change decimal requires digits on both sides of `.`",
            ));
        } else {
            return None;
        }
    }

    if last_nz_acc == 0 {
        Some(Ok(MinChange::Decimal {
            mantissa: U256::ZERO,
            scale: 0,
        }))
    } else {
        Some(Ok(MinChange::Decimal {
            mantissa: U256::from(last_nz_acc),
            scale: last_nz_scale,
        }))
    }
}

/// Zero-allocation wide decimal parser supporting arbitrary leading zeros and full `U256` range.
fn parse_decimal_wide(raw: &str) -> Result<MinChange, &'static str> {
    let (whole, frac) = match raw.split_once('.') {
        Some((w, f)) => {
            if w.is_empty() || f.is_empty() || f.contains('.') {
                return Err("min_change decimal requires digits on both sides of `.`");
            }
            (w, f)
        }
        None => (raw, ""),
    };
    if !whole.bytes().all(|b| b.is_ascii_digit()) || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return Err("min_change must contain only ASCII digits and at most one `.`");
    }
    let trimmed_frac = frac.trim_end_matches('0');
    let scale = u8::try_from(trimmed_frac.len())
        .ok()
        .filter(|&s| s <= 77)
        .ok_or("min_change fractional precision exceeds 77 digits")?;

    let trimmed_whole = whole.trim_start_matches('0');
    let sig_frac = if trimmed_whole.is_empty() {
        trimmed_frac.trim_start_matches('0')
    } else {
        trimmed_frac
    };
    let sig_digits = trimmed_whole.len().saturating_add(sig_frac.len());
    if sig_digits == 0 {
        return Ok(MinChange::Decimal {
            mantissa: U256::ZERO,
            scale: 0,
        });
    }
    // `U256::MAX` has 78 decimal digits.
    if sig_digits > 78 {
        return Err("min_change overflows U256");
    }

    let mantissa = if sig_digits <= 19 {
        let mut acc = 0_u64;
        for b in trimmed_whole.bytes().chain(sig_frac.bytes()) {
            acc = acc
                .wrapping_mul(10)
                .wrapping_add(u64::from(b.wrapping_sub(b'0')));
        }
        U256::from(acc)
    } else if sig_digits <= 38 {
        let mut acc = 0_u128;
        for b in trimmed_whole.bytes().chain(sig_frac.bytes()) {
            acc = acc
                .wrapping_mul(10)
                .wrapping_add(u128::from(b.wrapping_sub(b'0')));
        }
        U256::from(acc)
    } else {
        let mut acc = U256::ZERO;
        let mut chunk_val = 0_u64;
        let mut chunk_len = 0_usize;
        for b in trimmed_whole.bytes().chain(sig_frac.bytes()) {
            chunk_val = chunk_val
                .wrapping_mul(10)
                .wrapping_add(u64::from(b.wrapping_sub(b'0')));
            chunk_len = chunk_len.wrapping_add(1);
            if chunk_len == 19 {
                let factor = POW10_U256
                    .get(19)
                    .copied()
                    .ok_or("min_change overflows U256")?;
                acc = acc
                    .checked_mul(factor)
                    .and_then(|v| v.checked_add(U256::from(chunk_val)))
                    .ok_or("min_change overflows U256")?;
                chunk_val = 0;
                chunk_len = 0;
            }
        }
        if chunk_len > 0 {
            let factor = POW10_U256
                .get(chunk_len)
                .copied()
                .ok_or("min_change overflows U256")?;
            acc = acc
                .checked_mul(factor)
                .and_then(|v| v.checked_add(U256::from(chunk_val)))
                .ok_or("min_change overflows U256")?;
        }
        acc
    };

    Ok(MinChange::Decimal { mantissa, scale })
}

/// Checked `10^exp` in `U256` (`None` when `exp > 77`).
#[inline]
fn pow10_u256(exp: u8) -> Option<U256> {
    POW10_U256.get(usize::from(exp)).copied()
}

/// How a schema attribute's drift is computed.
#[expect(clippy::exhaustive_enums, reason = "closed attribute comparison kinds")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AttrKind {
    /// An amount, compared with a tolerance.
    Quantity {
        /// Drift tolerance.
        tolerance_bps: Bps,
        /// Smallest change worth a transaction.
        min_change: MinChange,
        /// Whether the amount grows by itself (DD-30).
        accrual: Accrual,
    },
    /// A weight map, compared entry by entry.
    Weights {
        /// Drift tolerance per entry.
        tolerance_bps: Bps,
        /// Most entries the schema allows.
        max_items: u16,
    },
    /// Compared for equality: asset, address, flag, enum, object, tick range or pool key.
    Exact,
    /// Drift computed by the provider's `drift` block.
    Term,
}

/// Whether a quantity grows by itself.
#[expect(clippy::exhaustive_enums, reason = "closed accrual grammar (DD-30)")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Accrual {
    /// It accrues (an interest-bearing balance): surplus never triggers a decrease.
    Up,
    /// It does not.
    None,
}

/// What removing a position block does.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed destroy grammar (design §3.3)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestroyMode {
    /// Run the resource's `destroy` action.
    Action,
    /// Stop managing the position and leave it on chain.
    Unmanage,
}

/// A provider action, by kind.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed provider action kinds (design §3.3)"
)]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TransitionKey {
    /// `action "create"`.
    Create,
    /// `action "increase"`.
    Increase,
    /// `action "decrease"`.
    Decrease,
    /// `action "update" "<attr>"`.
    Update(AttrName),
    /// `action "harvest"`.
    Harvest,
    /// `action "destroy"`.
    Destroy,
}

#[cfg(test)]
mod tests {
    use proptest::collection::{btree_map, btree_set, vec};
    use proptest::prelude::*;

    use super::*;
    use crate::model::json::{refuses, round_trip};
    use crate::model::strategies::{attr_name, bps, chain, type_ref, u256};

    /// `ResourceSpecs` as a field, the way consumers embed it.
    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Library {
        #[serde(with = "serde_pairs")]
        specs: ResourceSpecs,
    }

    fn transition_key() -> impl Strategy<Value = TransitionKey> {
        prop_oneof![
            Just(TransitionKey::Create),
            Just(TransitionKey::Increase),
            Just(TransitionKey::Decrease),
            attr_name().prop_map(TransitionKey::Update),
            Just(TransitionKey::Harvest),
            Just(TransitionKey::Destroy),
        ]
    }

    fn min_change() -> impl Strategy<Value = MinChange> {
        prop_oneof![
            u256().prop_map(MinChange::Raw),
            (u256(), 0_u8..=18_u8)
                .prop_map(|(mantissa, scale)| MinChange::Decimal { mantissa, scale }),
        ]
    }

    fn attr_kind() -> impl Strategy<Value = AttrKind> {
        prop_oneof![
            (
                bps(),
                min_change(),
                prop_oneof![Just(Accrual::Up), Just(Accrual::None)]
            )
                .prop_map(|(tolerance_bps, min_change, accrual)| AttrKind::Quantity {
                    tolerance_bps,
                    min_change,
                    accrual,
                }),
            (bps(), any::<u16>()).prop_map(|(tolerance_bps, max_items)| AttrKind::Weights {
                tolerance_bps,
                max_items,
            }),
            Just(AttrKind::Exact),
            Just(AttrKind::Term),
        ]
    }

    fn attr_spec() -> impl Strategy<Value = AttrSpec> {
        (
            prop_oneof![
                Just(AttrRole::Identity),
                Just(AttrRole::Target),
                Just(AttrRole::Policy)
            ],
            attr_kind(),
            any::<bool>(),
        )
            .prop_map(|(role, kind, required)| AttrSpec {
                role,
                kind,
                required,
            })
    }

    fn resource_spec() -> impl Strategy<Value = ResourceSpec> {
        (
            type_ref(),
            (
                prop_oneof![Just(IdentityKind::Derived), Just(IdentityKind::Bound)],
                prop_oneof![Just(Fungibility::Fungible), Just(Fungibility::NonFungible)],
                prop_oneof![Just(DestroyMode::Action), Just(DestroyMode::Unmanage)],
                prop_oneof![Just(AbsorbsDecl::Declared), Just(AbsorbsDecl::Undeclared)],
                prop_oneof![Just(Discovery::Declared), Just(Discovery::Absent)],
                prop_oneof![Just(InitialPolicy::Accepted), Just(InitialPolicy::Refused)],
                prop_oneof![Just(FundingMode::Single), Just(FundingMode::ClmmPair)],
            ),
            btree_set(chain(), 0..3),
            btree_map(attr_name(), attr_spec(), 0..4),
            btree_set(transition_key(), 0..4),
            btree_map(transition_key(), vec(attr_name(), 0..3), 0..3),
        )
            .prop_map(
                |(type_ref, flags, chains, attrs, transitions, followed_by)| ResourceSpec {
                    type_ref,
                    identity: flags.0,
                    fungibility: flags.1,
                    chains,
                    attrs,
                    transitions,
                    followed_by,
                    destroy: flags.2,
                    absorbs: flags.3,
                    discovery: flags.4,
                    initial: flags.5,
                    funding: flags.6,
                },
            )
    }

    proptest! {
        #[test]
        fn model_resource_spec_round_trips(spec in resource_spec()) {
            prop_assert_eq!(round_trip(&spec), spec);
        }

        #[test]
        fn model_resource_specs_round_trip_as_pairs(specs in vec(resource_spec(), 0..3)) {
            let library = Library {
                specs: specs.into_iter().map(|spec| (spec.type_ref.clone(), spec)).collect(),
            };
            prop_assert_eq!(round_trip(&library), library);
        }

        #[test]
        fn model_resource_transition_key_round_trips(key in transition_key()) {
            prop_assert_eq!(round_trip(&key), key);
        }
    }

    #[test]
    fn model_resource_transition_key_json_forms() {
        let update = TransitionKey::Update(AttrName::new("term").expect("valid"));
        assert_eq!(
            serde_json::to_string(&update).expect("serialises"),
            r#"{"update":"term"}"#
        );
        assert_eq!(
            serde_json::to_string(&TransitionKey::Harvest).expect("serialises"),
            r#""harvest""#
        );
        assert!(refuses::<TransitionKey>(r#"{"update":"not-a-name"}"#));
        assert!(refuses::<TransitionKey>(r#""mint""#));
    }

    proptest! {
        #[test]
        fn model_resource_spec_refuses_a_repeated_attribute(spec in resource_spec()) {
            let text = serde_json::to_string(&spec).expect("serialises");
            if let Some((name, attr)) = spec.attrs.iter().next() {
                let attr = serde_json::to_string(attr).expect("serialises");
                let repeated =
                    text.replacen(r#""attrs":{"#, &format!(r#""attrs":{{"{name}":{attr},"#), 1);
                prop_assert!(refuses::<ResourceSpec>(&repeated), "{}", repeated);
            }
        }
    }

    #[test]
    fn model_resource_followed_by_needs_pairs() {
        // A newtype-variant key is not a JSON object key: the map must go through serde_pairs.
        let map = BTreeMap::from([(TransitionKey::Create, Vec::<AttrName>::new())]);
        assert!(serde_json::to_string(&map).is_ok());
        let keyed = BTreeMap::from([(
            TransitionKey::Update(AttrName::new("term").expect("valid")),
            Vec::<AttrName>::new(),
        )]);
        assert!(serde_json::to_string(&keyed).is_err());
    }

    #[test]
    fn model_resource_min_change_decimal_scaling_resolves_multi_asset_decimals() {
        let one = MinChange::parse_decimal("1").expect("valid integer decimal");
        assert_eq!(one.resolve(Some(6)), Some(U256::from(1_000_000_u64)));
        assert_eq!(
            one.resolve(Some(18)),
            Some(U256::from(1_000_000_000_000_000_000_u128))
        );
        assert_eq!(one.resolve(None), None);

        let half = MinChange::parse_decimal("0.50").expect("valid fractional decimal");
        assert_eq!(
            half,
            MinChange::Decimal {
                mantissa: U256::from(5_u8),
                scale: 1
            }
        );
        assert_eq!(half.resolve(Some(6)), Some(U256::from(500_000_u64)));
        assert_eq!(
            half.resolve(Some(18)),
            Some(U256::from(500_000_000_000_000_000_u128))
        );

        // Positive sub-wei decimal rounds up to 1 smallest unit instead of collapsing to 0.
        let sub_unit = MinChange::parse_decimal("0.0000001").expect("valid 7-dec");
        assert_eq!(sub_unit.resolve(Some(6)), Some(U256::from(1_u8)));

        let zero = MinChange::parse_decimal("0.00").expect("valid zero");
        assert_eq!(zero.resolve(None), Some(U256::ZERO));

        for bad in [
            "", ".5", "10.", "-1", "+1", "1e6", "1.2.3", "abc", ".a", "1.a.2",
        ] {
            assert!(
                MinChange::parse_decimal(bad).is_err(),
                "expected invalid decimal `{bad}`"
            );
        }
    }

    #[test]
    fn model_resource_pow10_lut_and_wide_decimal_parity() {
        let ten = U256::from(10_u8);
        let mut expected = U256::from(1_u8);
        for exp in 0_u8..=77 {
            assert_eq!(pow10_u256(exp), Some(expected), "10^{exp}");
            if exp < 77 {
                expected = expected.checked_mul(ten).expect("10^77 fits in U256");
            }
        }
        assert_eq!(pow10_u256(78), None);
        assert_eq!(pow10_u256(u8::MAX), None);

        // Exact U256::MAX boundary and U256::MAX + 1 overflow
        let max_str = U256::MAX.to_string();
        assert_eq!(
            MinChange::parse_decimal(&max_str),
            Ok(MinChange::Decimal {
                mantissa: U256::MAX,
                scale: 0,
            })
        );
        let max_with_leading_zeros = format!("000000000000000000000000{max_str}.00000");
        assert_eq!(
            MinChange::parse_decimal(&max_with_leading_zeros),
            Ok(MinChange::Decimal {
                mantissa: U256::MAX,
                scale: 0,
            })
        );
        let max_plus_one =
            "115792089237316195423570985008687907853269984665640564039457584007913129639936";
        assert_eq!(
            MinChange::parse_decimal(max_plus_one),
            Err("min_change overflows U256")
        );

        // 77 fractional digits (accepted) vs 78 fractional digits (rejected)
        let frac77 = format!("0.{}1", "0".repeat(76));
        assert_eq!(
            MinChange::parse_decimal(&frac77),
            Ok(MinChange::Decimal {
                mantissa: U256::from(1_u8),
                scale: 77,
            })
        );
        let frac78 = format!("0.{}1", "0".repeat(77));
        assert_eq!(
            MinChange::parse_decimal(&frac78),
            Err("min_change fractional precision exceeds 77 digits")
        );

        // Error precedence: second dot takes precedence over non-digit; empty side takes precedence
        assert_eq!(
            MinChange::parse_decimal("1.a.2"),
            Err("min_change decimal requires digits on both sides of `.`")
        );
        assert_eq!(
            MinChange::parse_decimal(".a"),
            Err("min_change decimal requires digits on both sides of `.`")
        );

        // Wide U256 (> u128::MAX) resolve both up and down with exact ceiling rounding
        let wide_mc = MinChange::parse_decimal(
            "1234567890123456789012345678901234567890.12345678901234567890",
        )
        .expect("wide decimal");
        let resolved_up = wide_mc.resolve(Some(24)).expect("scale up");
        assert_eq!(
            resolved_up.to_string(),
            "1234567890123456789012345678901234567890123456789012345678900000"
        );
        let resolved_down = wide_mc.resolve(Some(6)).expect("scale down");
        assert_eq!(
            resolved_down.to_string(),
            "1234567890123456789012345678901234567890123457"
        );
        // Exact division (zero remainder) must not round up
        let exact_div = MinChange::parse_decimal("100.500000").expect("exact");
        assert_eq!(exact_div.resolve(Some(1)), Some(U256::from(1005_u64)));
        assert_eq!(exact_div.resolve(Some(0)), Some(U256::from(101_u64)));
        // Overflow in resolve returns None
        let near_max = MinChange::Decimal {
            mantissa: U256::MAX,
            scale: 0,
        };
        assert_eq!(near_max.resolve(Some(1)), None);
        assert_eq!(near_max.resolve(Some(0)), Some(U256::MAX));
        // Wide > u128::MAX exact division (zero remainder)
        let wide_exact = MinChange::Decimal {
            mantissa: pow10_u256(50).expect("10^50"),
            scale: 10,
        };
        assert_eq!(wide_exact.resolve(Some(6)), pow10_u256(46));
    }
}
