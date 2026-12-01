//! Executables: bound calls, venue specs, and the sealed transactions a plan approves
//! (design §4.2 "Executables and approval").

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use alloy_primitives::{Address, B256, Bytes, U256};
use hpm_domain::{AssetId, CanonicalWriter, Chain, DiagCode, ExecutableId, SafePin};
use serde::{Deserialize, Serialize};

use super::{
    AbiShape, AbiValue, ApprovalSpec, CodeIdentity, DeclaredBound, IntentIndex, StepBound,
    WriteCanonical, serde_pairs,
};
use crate::lowered::SealedCodePin;

/// One call bound to exact calldata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundCall {
    /// Index of the call in its round.
    pub index: u16,
    /// Chain it runs on.
    pub chain: Chain,
    /// The intent it serves.
    pub intent: IntentIndex,
    /// Called contract.
    pub target: Address,
    /// Native value sent.
    pub value: U256,
    /// Exact calldata.
    pub calldata: Bytes,
    /// Bounds the provider declares on it.
    pub bounds: Vec<DeclaredBound>,
    /// Code identity of every contract it reaches.
    pub pins: Vec<(Address, CodeIdentity)>,
    /// The approval it is, if it is one (`Some` iff the call is an approve).
    pub approval: Option<ApprovalSpec>,
    /// Read-backs to run after the run settles.
    pub verify: Vec<ReadBackSpec>,
}

/// A read-back run after a run settles (`E7104` on a mismatch).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadBackSpec {
    /// Name of the check.
    pub name: String,
    /// Called contract.
    pub target: Address,
    /// ABI-encoded call.
    pub calldata: Bytes,
    /// Expected decoded value.
    pub expect: AbiValue,
    /// Why it is expected.
    pub reason: String,
}

/// Text form of a pool kind, `[a-z][a-z0-9_]*`, at most [`PoolKindSlug::MAX_LEN`] bytes.
///
/// Compared as data and never matched on (design §2.2 "Pool kinds are opaque to new code"); only
/// `hpm-pool-state::ids` converts it to and from its pool-kind tag. Serialises as its text and
/// deserialises only through [`PoolKindSlug::new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PoolKindSlug(String);

/// Text that is not a valid [`PoolKindSlug`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "invalid pool kind `{0}`: expected 1 to 32 characters of [a-z0-9_], starting with a letter"
)]
pub struct PoolKindSlugError(pub String);

impl PoolKindSlugError {
    /// Stable diagnostic code: a venue names a pool kind that cannot exist.
    ///
    /// `E3107` ("Recipe type error") is reused because design §3.7 assigns no code to a
    /// malformed slug: the slug is a typed value of a venue or a plan artefact, and text that
    /// cannot parse is a type error of that value. The erratum is recorded for §3.7.
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        DiagCode::E3107
    }
}

impl PoolKindSlug {
    /// Most bytes a slug may have.
    pub const MAX_LEN: usize = 32;

    /// Builds a validated slug.
    ///
    /// # Errors
    ///
    /// Returns [`PoolKindSlugError`] if `slug` is empty, too long, does not start with a
    /// lowercase letter or has a character outside `[a-z0-9_]`.
    pub fn new(slug: &str) -> Result<Self, PoolKindSlugError> {
        Self::try_from(String::from(slug))
    }

    /// The slug's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `[a-z][a-z0-9_]*`, 1 to [`PoolKindSlug::MAX_LEN`] bytes.
fn is_pool_kind_slug(slug: &str) -> bool {
    let mut bytes = slug.bytes();
    slug.len() <= PoolKindSlug::MAX_LEN
        && bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

impl TryFrom<String> for PoolKindSlug {
    type Error = PoolKindSlugError;

    fn try_from(slug: String) -> Result<Self, Self::Error> {
        if is_pool_kind_slug(&slug) {
            Ok(Self(slug))
        } else {
            Err(PoolKindSlugError(slug))
        }
    }
}

impl FromStr for PoolKindSlug {
    type Err = PoolKindSlugError;

    fn from_str(slug: &str) -> Result<Self, Self::Err> {
        Self::new(slug)
    }
}

impl From<PoolKindSlug> for String {
    fn from(slug: PoolKindSlug) -> Self {
        slug.0
    }
}

impl fmt::Display for PoolKindSlug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The slug's text.
impl WriteCanonical for PoolKindSlug {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_str(&self.0);
    }
}

/// How a swap leg converts.
#[expect(
    clippy::exhaustive_enums,
    reason = "a leg swaps through pools or wraps native"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum LegKind {
    /// Through pools of one kind.
    Pool {
        /// The pools' kind.
        pool_kind: PoolKindSlug,
        /// The pools, in path order.
        pools: Vec<Address>,
    },
    /// The wrapped-native venue's 1:1 `deposit()`.
    WrapNative,
}

/// One swap leg.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapLegSpec {
    /// How it converts.
    pub kind: LegKind,
    /// Token in.
    pub token_in: AssetId,
    /// Token out.
    pub token_out: AssetId,
    /// Exact amount in.
    pub amount_in: U256,
    /// Enforced minimum out.
    pub min_out: U256,
}

/// A balance an owner must hold after a swap group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BalanceCheckSpec {
    /// The asset.
    pub asset: AssetId,
    /// The owner.
    pub owner: Address,
    /// The minimum balance.
    pub min_balance: U256,
}

/// The swap legs of one venue, ready to bind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapBatchSpec {
    /// The venue.
    pub venue: VenueSpec,
    /// Holder that swaps.
    pub holder: Address,
    /// Legs in order.
    pub legs: Vec<SwapLegSpec>,
    /// Balance checks closing the batch.
    pub checks: Vec<BalanceCheckSpec>,
    /// Deadline of the swap call.
    pub deadline: u64,
}

/// A provider `venue` block: how its swaps are encoded and its pools judged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VenueSpec {
    /// Venue name.
    pub name: String,
    /// Chain it serves.
    pub chain: Chain,
    /// Pool kinds it routes through.
    pub pool_kinds: Vec<PoolKindSlug>,
    /// How its calls are encoded.
    pub kind: VenueKind,
    /// How a pool is judged eligible; `None` only for a venue without pools.
    pub eligibility: Option<EligibilityTemplate>,
    /// TWAP read per pool, if the venue prices assets (DD-20).
    pub twap: Option<ReadTemplate>,
    /// Fee-cap read per pool, if any.
    pub fee_cap: Option<ReadTemplate>,
}

/// A venue's `eligibility` rule: a read per pool and how its answer is accepted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EligibilityTemplate {
    /// The read.
    pub read: ReadTemplate,
    /// How its answer is accepted.
    pub accept: EligibilityPredicate,
}

/// How an eligibility read's answer is accepted.
#[expect(
    clippy::exhaustive_enums,
    reason = "an eligibility read returns an address or a bool"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EligibilityPredicate {
    /// An address that must be non-zero.
    NonZeroAddress,
    /// A `bool` that must be true.
    True,
}

/// A read `hpm-hcl` instantiates per pool.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadTemplate {
    /// Function selector.
    pub selector: [u8; 4],
    /// Input tuple, as a Solidity type string.
    pub input: String,
    /// Output shape.
    pub output: AbiShape,
    /// Code identity of the called contract.
    pub pin: CodeIdentity,
}

/// How a venue's calls are encoded.
#[expect(
    clippy::exhaustive_enums,
    reason = "a venue batches commands or calls per leg"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum VenueKind {
    /// One call carrying a list of commands.
    CommandBatch(CommandBatchSpec),
    /// One call per leg.
    PerLeg(PerLegSpec),
}

/// A command-batch venue's encoding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandBatchSpec {
    /// The router.
    pub target: Address,
    /// Its execute selector.
    pub selector: [u8; 4],
    /// Command-byte flags that must never be set.
    pub forbidden_flags: u8,
    /// Exact-input swap command per pool kind.
    #[serde(deserialize_with = "serde_pairs::unique_object::deserialize")]
    pub exact_in: BTreeMap<PoolKindSlug, CommandLayout>,
    /// The balance-check command.
    pub balance_check: CommandLayout,
    /// The wrap-native command, if the venue has one.
    pub wrap_native: Option<CommandLayout>,
}

/// One command of a command-batch venue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandLayout {
    /// Command byte.
    pub id: u8,
    /// Input tuple, as a Solidity type string.
    pub input: String,
    /// What each tuple field carries.
    pub fields: Vec<CommandField>,
}

/// What a command or per-leg call field carries.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed swap call field roles (design §3.3)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandField {
    /// The pool path.
    Pools,
    /// Token in.
    TokenIn,
    /// Amount spent.
    AmountSpend,
    /// Whether the holder pays.
    PayerIsUser,
    /// Minimum out.
    MinOut,
    /// Recipient.
    Recipient,
    /// Checked asset.
    Asset,
    /// Checked owner.
    Owner,
    /// Checked minimum balance.
    MinBalance,
    /// Amount (wrap).
    Amount,
}

/// A per-leg venue's encoding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerLegSpec {
    /// The router.
    pub target: Address,
    /// Its swap selector.
    pub selector: [u8; 4],
    /// Input tuple, as a Solidity type string.
    pub input: String,
    /// What each tuple field carries.
    pub fields: Vec<CommandField>,
    /// Selector of a deadline wrapper, if the router has one.
    pub deadline_wrapper: Option<[u8; 4]>,
}

/// One transaction of a plan, sealed for approval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedExecutable {
    /// Its id (DD-05: bytes, nonce, plan block and modes; no fees or gas limit).
    pub id: ExecutableId,
    /// Position in the run.
    pub step: u16,
    /// Chain it runs on.
    pub chain: Chain,
    /// The transaction.
    pub envelope: Envelope,
    /// Its bounds and their enforcement.
    pub bounds: Vec<StepBound>,
    /// Code pins the gate re-checks.
    pub code_pins: Vec<SealedCodePin>,
    /// Gas ceiling of the approval.
    pub gas_ceiling: u64,
    /// Deadline.
    pub deadline: u64,
    /// Read-backs after settlement.
    pub verify: Vec<ReadBackSpec>,
    /// The intents it executes.
    pub intents: Vec<IntentIndex>,
}

/// The transaction of a sealed executable.
#[expect(clippy::exhaustive_enums, reason = "one envelope per holder layer")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Envelope {
    /// An EOA transaction.
    Eoa(EoaTx),
    /// A Safe transaction (boxed: the large variant).
    Safe(Box<SafeExecutable>),
}

/// An EOA transaction, without fees or gas limit (DD-05).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EoaTx {
    /// Sender.
    pub from: Address,
    /// Account nonce.
    pub nonce: u64,
    /// Called contract.
    pub to: Address,
    /// Native value.
    pub value: U256,
    /// Calldata.
    pub data: Bytes,
}

/// A Safe transaction and how it is submitted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafeExecutable {
    /// The Safe at the plan block; its nonce is the transaction's nonce.
    pub safe: SafePin,
    /// The EOA that submits `execTransaction`.
    pub submitter: Address,
    /// The transaction.
    pub tx: SafeTx,
    /// Its EIP-712 hash.
    pub safe_tx_hash: B256,
    /// The calls inside a batch.
    pub inner: Vec<MultiSendCall>,
}

/// The only two Safe transactions `hpm` builds.
///
/// `safeTxGas`, `baseGas` and `gasPrice` are zero, `gasToken` and `refundReceiver` are the zero
/// address, and the nonce is [`SafePin::nonce`]; no other shape is representable.
#[expect(
    clippy::exhaustive_enums,
    reason = "a Safe batch or a nonce-burning rejection"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SafeTx {
    /// Value 0, `DELEGATECALL` to the pinned `MultiSendCallOnly`.
    Batch {
        /// The pinned `MultiSendCallOnly`.
        multisend: Address,
        /// The encoded `multiSend` call.
        data: Bytes,
    },
    /// Value 0, `CALL` to the Safe itself with empty data: burns the nonce.
    Rejection,
}

/// One call inside a Safe batch (operation `CALL` only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultiSendCall {
    /// Called contract.
    pub to: Address,
    /// Native value.
    pub value: U256,
    /// Calldata.
    pub data: Bytes,
}

#[cfg(test)]
pub(in crate::model) mod tests {
    use std::collections::BTreeSet;

    use alloy_primitives::address;
    use hpm_domain::{AccountCode, SafeVersion};

    use super::*;
    use crate::lowered::SealedProxyExpectation;
    use crate::model::abi::AbiScalar;
    use crate::model::approval::tests::artifact;
    use crate::model::enforcement::tests::every_bound;
    use crate::model::json::{refuses, round_trip};
    use crate::model::transition::tests::approval;
    use crate::model::{BoundKind, BoundSource, PlanArtifact, ReadCallId};

    const ROUTER: Address = address!("0x00000000000000000000000000000000000000a1");
    const HOLDER: Address = address!("0x1111111111111111111111111111111111111111");
    const SAFE: Address = address!("0x3333333333333333333333333333333333333333");

    fn slug(text: &str) -> PoolKindSlug {
        PoolKindSlug::new(text).expect("valid slug")
    }

    pub(in crate::model) fn swap_leg() -> SwapLegSpec {
        SwapLegSpec {
            kind: LegKind::Pool {
                pool_kind: slug("clmm"),
                pools: vec![ROUTER],
            },
            token_in: AssetId::native(Chain::Base),
            token_out: AssetId::erc20(Chain::Base, ROUTER),
            amount_in: U256::from(100_u8),
            min_out: U256::from(99_u8),
        }
    }

    fn template() -> ReadTemplate {
        ReadTemplate {
            selector: [0x1a, 0x68, 0x65, 0x02],
            input: "(address)".into(),
            output: AbiShape::Scalar(AbiScalar::Address),
            pin: CodeIdentity::Attested {
                by: ReadCallId(B256::repeat_byte(0x0d)),
            },
        }
    }

    fn layout(id: u8, fields: Vec<CommandField>) -> CommandLayout {
        CommandLayout {
            id,
            input: "(address,uint256)".into(),
            fields,
        }
    }

    /// One venue of each kind.
    pub(in crate::model) fn venues() -> [VenueSpec; 2] {
        let batch = VenueSpec {
            name: "router".into(),
            chain: Chain::Base,
            pool_kinds: vec![slug("clmm"), slug("constant_product")],
            kind: VenueKind::CommandBatch(CommandBatchSpec {
                target: ROUTER,
                selector: [0x24, 0x85, 0x6b, 0xc3],
                forbidden_flags: 0x80,
                exact_in: BTreeMap::from([(
                    slug("clmm"),
                    layout(
                        0,
                        vec![
                            CommandField::Recipient,
                            CommandField::AmountSpend,
                            CommandField::MinOut,
                            CommandField::Pools,
                            CommandField::PayerIsUser,
                            CommandField::TokenIn,
                        ],
                    ),
                )]),
                balance_check: layout(
                    1,
                    vec![
                        CommandField::Asset,
                        CommandField::Owner,
                        CommandField::MinBalance,
                    ],
                ),
                wrap_native: Some(layout(2, vec![CommandField::Amount])),
            }),
            eligibility: Some(EligibilityTemplate {
                read: template(),
                accept: EligibilityPredicate::NonZeroAddress,
            }),
            twap: Some(template()),
            fee_cap: None,
        };
        let per_leg = VenueSpec {
            name: "wrapper".into(),
            chain: Chain::Base,
            pool_kinds: Vec::new(),
            kind: VenueKind::PerLeg(PerLegSpec {
                target: ROUTER,
                selector: [0xd0, 0xe3, 0x0d, 0xb0],
                input: "()".into(),
                fields: vec![CommandField::Amount],
                deadline_wrapper: Some([0x5a, 0xe4, 0x01, 0xdc]),
            }),
            eligibility: Some(EligibilityTemplate {
                read: template(),
                accept: EligibilityPredicate::True,
            }),
            twap: None,
            fee_cap: Some(template()),
        };
        [batch, per_leg]
    }

    fn safe_pin() -> SafePin {
        SafePin {
            address: SAFE,
            version: SafeVersion::V1_4_1,
            singleton: ROUTER,
            singleton_codehash: B256::repeat_byte(0x51),
            proxy_codehash: B256::repeat_byte(0x52),
            owners: BTreeMap::from([(HOLDER, AccountCode::Empty)]),
            threshold: 1,
            tx_guard: Address::ZERO,
            modules: BTreeSet::new(),
            fallback_handler: Address::ZERO,
            nonce: U256::from(9_u8),
        }
    }

    /// One executable of each envelope kind.
    pub(in crate::model) fn executables() -> Vec<SealedExecutable> {
        let pin = SealedCodePin {
            address: ROUTER,
            expected_runtime_codehash: B256::repeat_byte(0x0c),
            invoked_selectors: vec![[0x24, 0x85, 0x6b, 0xc3]],
            proxy: SealedProxyExpectation::None,
        };
        let eoa = SealedExecutable {
            id: ExecutableId(B256::repeat_byte(0x01)),
            step: 0,
            chain: Chain::Base,
            envelope: Envelope::Eoa(EoaTx {
                from: HOLDER,
                nonce: 7,
                to: ROUTER,
                value: U256::ZERO,
                data: Bytes::from_static(&[0x24, 0x85, 0x6b, 0xc3]),
            }),
            bounds: every_bound(),
            code_pins: vec![pin],
            gas_ceiling: 300_000,
            deadline: 1_794_000_600,
            verify: vec![ReadBackSpec {
                name: "allowance_cleared".into(),
                target: ROUTER,
                calldata: Bytes::from_static(&[0xdd, 0x62, 0xed, 0x3e]),
                expect: AbiValue::Uint(U256::ZERO, 256),
                reason: "approvals are exact".into(),
            }],
            intents: vec![IntentIndex(0), IntentIndex(1)],
        };
        let safe = SealedExecutable {
            id: ExecutableId(B256::repeat_byte(0x02)),
            step: 1,
            envelope: Envelope::Safe(Box::new(SafeExecutable {
                safe: safe_pin(),
                submitter: HOLDER,
                tx: SafeTx::Batch {
                    multisend: ROUTER,
                    data: Bytes::from_static(&[0x8d, 0x80, 0xff, 0x0a]),
                },
                safe_tx_hash: B256::repeat_byte(0x5a),
                inner: vec![MultiSendCall {
                    to: ROUTER,
                    value: U256::from(1_u8),
                    data: Bytes::new(),
                }],
            })),
            code_pins: Vec::new(),
            ..eoa.clone()
        };
        vec![eoa, safe]
    }

    /// Exhaustive: a third Safe transaction shape must be named here.
    const fn safe_tx_tag(tx: &SafeTx) -> u8 {
        match tx {
            SafeTx::Batch { .. } => 0,
            SafeTx::Rejection => 1,
        }
    }

    #[test]
    fn model_executable_safe_tx_has_two_shapes_and_no_nonce() {
        let batch = SafeTx::Batch {
            multisend: ROUTER,
            data: Bytes::from_static(&[1]),
        };
        assert_eq!(safe_tx_tag(&batch), 0);
        assert_eq!(safe_tx_tag(&SafeTx::Rejection), 1);
        for tx in [batch, SafeTx::Rejection] {
            assert_eq!(round_trip(&tx), tx);
        }
        let router = format!("{ROUTER}").to_lowercase();
        assert!(
            serde_json::from_str::<SafeTx>(&format!(
                r#"{{"batch":{{"multisend":"{router}","data":"0x01"}}}}"#
            ))
            .is_ok()
        );
        for crafted in [
            format!(r#"{{"batch":{{"multisend":"{router}","data":"0x01","nonce":"0x9"}}}}"#),
            format!(r#"{{"batch":{{"multisend":"{router}","data":"0x01","operation":0}}}}"#),
            r#"{"rejection":{"nonce":"0x9"}}"#.to_owned(),
            r#"{"call":{"to":"0x00","data":"0x"}}"#.to_owned(),
        ] {
            assert!(refuses::<SafeTx>(&crafted), "{crafted}");
        }
    }

    #[test]
    fn model_executable_sealed_executables_round_trip() {
        for executable in executables() {
            assert_eq!(round_trip(&executable), executable);
        }
        let rejection = Envelope::Safe(Box::new(SafeExecutable {
            safe: safe_pin(),
            submitter: HOLDER,
            tx: SafeTx::Rejection,
            safe_tx_hash: B256::ZERO,
            inner: Vec::new(),
        }));
        assert_eq!(round_trip(&rejection), rejection);
    }

    #[test]
    fn model_executable_venues_and_swaps_round_trip() {
        let [batch, per_leg] = venues();
        for venue in [batch.clone(), per_leg] {
            assert_eq!(round_trip(&venue), venue);
        }
        let swaps = SwapBatchSpec {
            venue: batch,
            holder: HOLDER,
            legs: vec![
                swap_leg(),
                SwapLegSpec {
                    kind: LegKind::WrapNative,
                    ..swap_leg()
                },
            ],
            checks: vec![BalanceCheckSpec {
                asset: AssetId::erc20(Chain::Base, ROUTER),
                owner: HOLDER,
                min_balance: U256::from(99_u8),
            }],
            deadline: 1_794_000_600,
        };
        assert_eq!(round_trip(&swaps), swaps);
        let call = BoundCall {
            index: 0,
            chain: Chain::Base,
            intent: IntentIndex(3),
            target: ROUTER,
            value: U256::ZERO,
            calldata: Bytes::from_static(&[0x09, 0x5e, 0xa7, 0xb3]),
            bounds: vec![DeclaredBound {
                call: 0,
                kind: BoundKind::Deadline { unix: 1 },
                by: BoundSource::TxValue,
            }],
            pins: vec![(ROUTER, CodeIdentity::Observed(B256::repeat_byte(0x0c)))],
            approval: Some(approval()),
            verify: Vec::new(),
        };
        assert_eq!(round_trip(&call), call);
    }

    #[test]
    fn model_executable_pool_kind_slug_is_validated() {
        for valid in ["clmm", "constant_product", "v2", "a"] {
            let slug = slug(valid);
            assert_eq!(slug.as_str(), valid);
            assert_eq!(
                valid.parse::<PoolKindSlug>().map(String::from),
                Ok(valid.into())
            );
            assert_eq!(round_trip(&slug), slug);
        }
        let too_long = "a".repeat(PoolKindSlug::MAX_LEN.saturating_add(1));
        for invalid in [
            "",
            "Clmm",
            "2pool",
            "_x",
            "a-b",
            "a b",
            "é",
            too_long.as_str(),
        ] {
            assert_eq!(
                PoolKindSlug::new(invalid),
                Err(PoolKindSlugError(invalid.to_owned())),
                "{invalid:?}"
            );
        }
        assert_eq!(
            PoolKindSlugError(String::new()).diag_code(),
            DiagCode::E3107
        );
    }

    #[test]
    fn model_executable_crafted_pool_kind_json_fails() {
        let leg = serde_json::to_string(&swap_leg()).expect("serialises");
        assert!(leg.contains(r#""pool_kind":"clmm""#), "{leg}");
        for crafted in ["", "CLMM", "clmm v2", "clmm-x"] {
            let text = leg.replace(
                r#""pool_kind":"clmm""#,
                &format!(r#""pool_kind":"{crafted}""#),
            );
            assert!(refuses::<SwapLegSpec>(&text), "{crafted:?}");
        }
        let [batch, _] = venues();
        let text = serde_json::to_string(&batch).expect("serialises");
        assert!(refuses::<VenueSpec>(
            &text.replace(r#"["clmm","#, r#"["Clmm","#)
        ));
        assert!(refuses::<VenueSpec>(
            &text.replace(r#""exact_in":{"clmm""#, r#""exact_in":{"9""#)
        ));
    }

    #[test]
    fn model_executable_refuses_a_repeated_pool_kind() {
        let [batch, _] = venues();
        let text = serde_json::to_string(&batch).expect("serialises");
        let layout = serde_json::to_string(&layout(5, Vec::new())).expect("serialises");
        let repeated = text.replacen(
            r#""exact_in":{"#,
            &format!(r#""exact_in":{{"clmm":{layout},"#),
            1,
        );
        assert_ne!(repeated, text);
        assert!(refuses::<VenueSpec>(&repeated), "{repeated}");
        let other = text.replacen(
            r#""exact_in":{"#,
            &format!(r#""exact_in":{{"stable":{layout},"#),
            1,
        );
        assert!(!refuses::<VenueSpec>(&other), "{other}");
    }

    #[test]
    fn model_executable_plan_artifact_round_trips_with_a_canonical_intent_set() {
        let artifact = artifact();
        let back = round_trip(&artifact);
        assert_eq!(back, artifact);
        assert_eq!(back.schema, "hpm.plan/2");

        // `apply` recomputes the intent id from the intent set it reads back, so the set is
        // written exactly as it serialises alone (amounts above 2^64 included, as quantities)
        // and read back equal, even through `serde_json::Value`.
        let text = serde_json::to_string(&artifact).expect("serialises");
        let set_text = serde_json::to_string(&artifact.intent_set).expect("serialises");
        assert!(
            set_text.contains(r#""amount":"0xffffffffffffffffffffffffffffffff""#),
            "{set_text}"
        );
        assert!(
            text.contains(&format!(r#","intent_set":{set_text},"#)),
            "{text}"
        );
        assert_eq!(back.intent_set, artifact.intent_set);
        assert!(text.starts_with(r#"{"schema":"hpm.plan/2","#), "{text}");
        let value: serde_json::Value = serde_json::from_str(&text).expect("parses");
        let through_value: PlanArtifact = serde_json::from_value(value).expect("deserialises");
        assert_eq!(through_value, artifact);
    }
}
