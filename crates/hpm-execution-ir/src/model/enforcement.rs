//! Enforcement: the bounds providers declare, the inclusion-time mechanism `hpm-lowering`
//! assigns each one, and what `hpm-sim` checks (design §4.2 "Enforcement", §6).

use std::fmt;
use std::iter::FusedIterator;
use std::str::FromStr;

use alloy_primitives::{Address, U256};
use hpm_domain::{AssetId, DiagCode};
use serde::{Deserialize, Serialize};

use super::{CodeIdentity, YieldClass, is_identifier};

/// A bound a provider declares on one call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredBound {
    /// Index of the call in its action.
    pub call: u16,
    /// What is bounded.
    pub kind: BoundKind,
    /// Where the call itself carries the bound, if anywhere.
    pub by: BoundSource,
}

/// What a bound limits.
#[expect(clippy::exhaustive_enums, reason = "closed bound kinds (design §6.1)")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum BoundKind {
    /// At most this much of an asset leaves the holder.
    MaxSpent {
        /// The asset.
        asset: AssetId,
        /// The maximum.
        amount: U256,
    },
    /// At least this much of an asset arrives.
    MinReceived {
        /// The asset.
        asset: AssetId,
        /// The minimum.
        amount: U256,
        /// Its yield class, which decides whether the bound is mandatory.
        class: YieldClass,
    },
    /// The call reverts after this time.
    Deadline {
        /// Last valid time.
        unix: u64,
    },
    /// Proceeds go to this address.
    Recipient {
        /// The recipient.
        address: Address,
    },
    /// The called code is the pinned code.
    CodeIdentity {
        /// The contract.
        address: Address,
        /// Its pinned identity.
        pin: CodeIdentity,
    },
}

/// Where a call itself carries a bound.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed bound sources (design §3.3 BoundBy)"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum BoundSource {
    /// A call argument.
    Arg {
        /// Path of the argument.
        path: ArgPath,
    },
    /// The transaction value.
    TxValue,
    /// The action's own exact approval caps what can be pulled.
    Allowance {
        /// Index of the approving call.
        approval_call: u16,
    },
    /// Nowhere: only a guard or the simulation can enforce it.
    None,
}

/// Path of a call argument: `amount`, `params.amount0Min` or `params[0].recipient`.
///
/// Fields are identifiers `[A-Za-z_][A-Za-z0-9_]*` joined by `.`, each followed by any number of
/// decimal indexes `[n]` (no leading zero). Serialises as its text and deserialises only through
/// [`ArgPath::new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ArgPath(String);

/// Text that is not a valid [`ArgPath`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "invalid argument path `{0}`: expected fields [A-Za-z_][A-Za-z0-9_]* joined by `.`, each with optional [n] indexes"
)]
pub struct ArgPathError(pub String);

impl ArgPathError {
    /// Stable diagnostic code: the bound refers to an argument that cannot exist.
    ///
    /// `E3105` ("Bound refers to an unknown argument") is reused because design §3.7 assigns no
    /// code to a malformed path: a path that cannot parse cannot name an argument.
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        DiagCode::E3105
    }
}

/// One step of an [`ArgPath`].
#[expect(
    clippy::exhaustive_enums,
    reason = "a path step is a field or an index"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgStep<'a> {
    /// A named field (or the argument name, first).
    Field(&'a str),
    /// An array or tuple index.
    Index(u32),
}

impl ArgPath {
    /// Most bytes a path may have.
    pub const MAX_LEN: usize = 256;

    /// Builds a validated argument path.
    ///
    /// # Errors
    ///
    /// Returns [`ArgPathError`] if `path` is longer than [`ArgPath::MAX_LEN`] or does not follow
    /// the grammar.
    pub fn new(path: &str) -> Result<Self, ArgPathError> {
        Self::try_from(String::from(path))
    }

    /// The path's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The path's steps in order, starting with the argument name.
    #[must_use]
    pub fn steps(&self) -> ArgSteps<'_> {
        ArgSteps {
            rest: &self.0,
            at: At::Start,
        }
    }
}

impl TryFrom<String> for ArgPath {
    type Error = ArgPathError;

    fn try_from(path: String) -> Result<Self, Self::Error> {
        if path.len() <= Self::MAX_LEN && is_arg_path(&path) {
            Ok(Self(path))
        } else {
            Err(ArgPathError(path))
        }
    }
}

impl FromStr for ArgPath {
    type Err = ArgPathError;

    fn from_str(path: &str) -> Result<Self, Self::Err> {
        Self::new(path)
    }
}

impl From<ArgPath> for String {
    fn from(path: ArgPath) -> Self {
        path.0
    }
}

impl fmt::Display for ArgPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Iterator over the steps of an [`ArgPath`].
#[derive(Clone, Debug)]
pub struct ArgSteps<'a> {
    rest: &'a str,
    at: At,
}

/// Where the next step of a path starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum At {
    /// At the argument name.
    Start,
    /// After a field or an index.
    AfterStep,
}

impl<'a> Iterator for ArgSteps<'a> {
    type Item = ArgStep<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        match split_step(self.rest, self.at) {
            Split::Step(step, rest) => {
                self.rest = rest;
                self.at = At::AfterStep;
                Some(step)
            }
            Split::End | Split::Malformed => None,
        }
    }
}

/// At the end or at malformed text `next` leaves its state unchanged, so it keeps returning
/// `None`.
impl FusedIterator for ArgSteps<'_> {}

/// Result of splitting one step off the front of a path.
enum Split<'a> {
    /// Nothing is left.
    End,
    /// One step and the text after it.
    Step(ArgStep<'a>, &'a str),
    /// The text does not follow the grammar.
    Malformed,
}

/// Whether `path` is a whole, non-empty argument path.
fn is_arg_path(path: &str) -> bool {
    let mut rest = path;
    let mut at = At::Start;
    loop {
        match split_step(rest, at) {
            Split::End => return true,
            Split::Malformed => return false,
            Split::Step(_, after) => {
                rest = after;
                at = At::AfterStep;
            }
        }
    }
}

/// Splits the next step off `rest`: the leading field, or `.field` or `[index]` after it.
fn split_step(rest: &str, at: At) -> Split<'_> {
    if at == At::Start {
        return split_field(rest);
    }
    if rest.is_empty() {
        Split::End
    } else if let Some(field) = rest.strip_prefix('.') {
        split_field(field)
    } else if let Some(index) = rest.strip_prefix('[') {
        split_index(index)
    } else {
        Split::Malformed
    }
}

/// An identifier up to the next `.` or `[`.
fn split_field(text: &str) -> Split<'_> {
    let end = text.find(['.', '[']).unwrap_or(text.len());
    match text.split_at_checked(end) {
        Some((name, rest)) if is_identifier(name) => Split::Step(ArgStep::Field(name), rest),
        _ => Split::Malformed,
    }
}

/// Decimal digits without a leading zero, then `]`.
fn split_index(text: &str) -> Split<'_> {
    let Some((digits, rest)) = text.split_once(']') else {
        return Split::Malformed;
    };
    let canonical = digits == "0" || !digits.starts_with('0');
    let parsed = digits
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| digits.parse::<u32>().ok())
        .flatten();
    match parsed {
        Some(index) if canonical => Split::Step(ArgStep::Index(index), rest),
        _ => Split::Malformed,
    }
}

/// The inclusion-time mechanism that enforces a bound (§6).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed enforcement modes (design §6.1)"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum EnforcementMode {
    /// A guard check closing the batch.
    BatchGuard {
        /// Index of the guard call.
        guard_call: u16,
        /// The check.
        check: GuardCheckRef,
    },
    /// The call's own argument.
    NativeArg {
        /// Index of the call.
        call: u16,
        /// Path of the argument.
        path: ArgPath,
    },
    /// A balance-check command of a command-batch venue.
    NativeCheck {
        /// Index of the call.
        call: u16,
        /// Index of the command.
        command: u16,
    },
    /// The step's own exact approval caps what can be pulled (max spent only).
    Allowance {
        /// Index of the approving call.
        approval_call: u16,
    },
    /// Only the gate simulation enforces it.
    SimulationGateOnly(SimOnlyReason),
}

/// Why a bound is enforced only by the gate simulation.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed simulation-only reasons (DD-18, DD-42)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimOnlyReason {
    /// Code identity on an EOA, which has no guard.
    CodeIdentityOnEoa,
    /// An implementation slot of a proxy.
    ProxyImplementationSlot,
    /// A chain-native precompile.
    NativePrecompile,
    /// A receipt that is not a token.
    NonTokenReceipt,
    /// A fixed-rate yield on a manifest-pinned target, on an EOA (DD-42).
    ProtocolRateOnEoa,
    /// A non-market EOA step without a deadline argument; cancelled at expiry (DD-42).
    NoDeadlineArg,
}

/// A check of the post-condition guard.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardCheckRef {
    /// Section of the guard's check list.
    pub section: GuardSection,
    /// Index inside the section.
    pub index: u16,
}

/// Sections of the guard's check list.
#[expect(
    clippy::exhaustive_enums,
    reason = "the guard's fixed check sections (DD-19)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardSection {
    /// Deadline.
    Deadline,
    /// Code hash.
    Codehash,
    /// Beacon implementation.
    Beacon,
    /// Balance floor.
    BalanceFloor,
    /// Zero allowance after the batch.
    ZeroAllowance,
    /// Maximum spend against a calldata pre-balance (schema 1.x bundles only).
    MaxSpend,
    /// Balance delta against a calldata pre-balance (schema 1.x bundles only).
    BalanceDelta,
    /// Maximum spend against the batch-start snapshot (schema 2.0.0, DD-19).
    SnapshotMaxSpend,
    /// Balance delta against the batch-start snapshot (schema 2.0.0, DD-19).
    SnapshotBalanceDelta,
}

/// A bound of a sealed step and the mechanism that enforces it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepBound {
    /// The bound.
    pub bound: BoundKind,
    /// Its enforcement.
    pub mode: EnforcementMode,
}

#[cfg(test)]
pub(in crate::model) mod tests {
    use alloy_primitives::{B256, address};
    use hpm_domain::Chain;
    use proptest::prelude::*;

    use super::*;
    use crate::model::json::round_trip;

    const TOKEN: Address = address!("0x00000000000000000000000000000000000000a1");

    fn path(text: &str) -> ArgPath {
        ArgPath::new(text).expect("valid path")
    }

    /// One enforcement mode of every kind.
    pub(in crate::model) fn every_mode() -> Vec<EnforcementMode> {
        vec![
            EnforcementMode::BatchGuard {
                guard_call: 4,
                check: GuardCheckRef {
                    section: GuardSection::SnapshotMaxSpend,
                    index: 0,
                },
            },
            EnforcementMode::NativeArg {
                call: 1,
                path: path("params.amountOutMinimum"),
            },
            EnforcementMode::NativeCheck {
                call: 2,
                command: 3,
            },
            EnforcementMode::Allowance { approval_call: 0 },
            EnforcementMode::SimulationGateOnly(SimOnlyReason::NoDeadlineArg),
        ]
    }

    /// One step bound of every bound kind.
    pub(in crate::model) fn every_bound() -> Vec<StepBound> {
        let asset = AssetId::erc20(Chain::Base, TOKEN);
        let kinds = [
            BoundKind::MaxSpent {
                asset,
                amount: U256::from(10_u8),
            },
            BoundKind::MinReceived {
                asset,
                amount: U256::from(9_u8),
                class: YieldClass::Market,
            },
            BoundKind::Deadline {
                unix: 1_794_000_000,
            },
            BoundKind::Recipient { address: TOKEN },
            BoundKind::CodeIdentity {
                address: TOKEN,
                pin: CodeIdentity::Observed(B256::repeat_byte(0x0c)),
            },
        ];
        kinds
            .into_iter()
            .zip(every_mode())
            .map(|(bound, mode)| StepBound { bound, mode })
            .collect()
    }

    #[test]
    fn model_enforcement_bounds_round_trip() {
        for bound in every_bound() {
            assert_eq!(round_trip(&bound), bound);
        }
        for by in [
            BoundSource::Arg {
                path: path("params[0].recipient"),
            },
            BoundSource::TxValue,
            BoundSource::Allowance { approval_call: 1 },
            BoundSource::None,
        ] {
            let declared = DeclaredBound {
                call: 1,
                kind: BoundKind::Deadline { unix: 1 },
                by,
            };
            assert_eq!(round_trip(&declared), declared);
        }
        for section in [
            GuardSection::Deadline,
            GuardSection::Codehash,
            GuardSection::Beacon,
            GuardSection::BalanceFloor,
            GuardSection::ZeroAllowance,
            GuardSection::MaxSpend,
            GuardSection::BalanceDelta,
            GuardSection::SnapshotMaxSpend,
            GuardSection::SnapshotBalanceDelta,
        ] {
            let check = GuardCheckRef { section, index: 2 };
            assert_eq!(round_trip(&check), check);
        }
    }

    #[test]
    fn model_enforcement_arg_path_steps() {
        assert_eq!(
            path("params[0].recipient").steps().collect::<Vec<_>>(),
            [
                ArgStep::Field("params"),
                ArgStep::Index(0),
                ArgStep::Field("recipient")
            ]
        );
        assert_eq!(
            path("data[12][3]").steps().collect::<Vec<_>>(),
            [
                ArgStep::Field("data"),
                ArgStep::Index(12),
                ArgStep::Index(3)
            ]
        );
        assert_eq!(
            path("amount").steps().collect::<Vec<_>>(),
            [ArgStep::Field("amount")]
        );
        assert_eq!(path("params.amount0Min").to_string(), "params.amount0Min");
    }

    #[test]
    fn model_enforcement_arg_path_rejects_malformed_text() {
        for text in [
            "",
            ".amount",
            "amount.",
            "params..x",
            "params[]",
            "params[01]",
            "params[-1]",
            "params[+1]",
            "params[1",
            "params]1[",
            "params[4294967296]",
            "[0]",
            "9lives",
            "a b",
            "a.é",
            "params[0]x",
        ] {
            assert_eq!(
                ArgPath::new(text),
                Err(ArgPathError(text.to_owned())),
                "{text:?}"
            );
        }
        let long = "a".repeat(ArgPath::MAX_LEN.saturating_add(1));
        assert!(ArgPath::new(&long).is_err());
        assert!(ArgPath::new(&"a".repeat(ArgPath::MAX_LEN)).is_ok());
        assert_eq!(ArgPathError(String::new()).diag_code(), DiagCode::E3105);
    }

    proptest! {
        #[test]
        fn model_enforcement_arg_path_round_trips(
            text in "[a-z_][a-zA-Z0-9_]{0,6}(\\[(0|[1-9][0-9]{0,3})\\])?(\\.[a-z_][a-z0-9]{0,4}){0,3}",
        ) {
            let path = ArgPath::new(&text).expect("valid by construction");
            prop_assert_eq!(path.as_str(), text.as_str());
            prop_assert_eq!(round_trip(&path), path);
        }
    }
}
