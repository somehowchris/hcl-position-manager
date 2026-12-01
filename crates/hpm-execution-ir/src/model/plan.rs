//! Planning seam types: what `hpm-flow`, `hpm-runtime` and `hpm-routing` exchange while one plan
//! is built (design §4.2 "Planning seam types", §5.4.5).
//!
//! `hpm-flow` asks for routes with [`RouteQuery`]s, the runtime answers them with
//! [`RouteAnswers`], and [`PlanInputs`] names everything the intent id is a pure function of
//! (INV-DS-10).

use std::collections::BTreeMap;
use std::fmt;

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{AssetId, CanonicalWriter, Chain};
use serde::{Deserialize, Serialize};

use super::{
    BucketId, IntentIndex, RateKind, SwapLegSpec, WriteCanonical, YieldClass, serde_pairs,
};

/// The holder an obligation or a route belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HolderRef {
    /// Chain the holder acts on.
    pub chain: Chain,
    /// Holder address.
    pub holder: Address,
}

/// How a token obligation's supply is guaranteed (`TokenObligation.credit`, §5.4.5).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed credit kinds of the flow planner (§5.4.5)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Credit {
    /// Held now and reserved for this plan.
    Reserved,
    /// Produced by an earlier step whose bound enforces the amount.
    EnforcedByBound,
    /// Produced inside the same guarded batch of an atomic holder.
    GuardBatch,
    /// Produced by an earlier step without an enforced amount: never spent in the same round.
    Unenforced,
}

/// Identity of one route query within a plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RouteQueryId(pub u32);

impl fmt::Display for RouteQueryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl WriteCanonical for RouteQueryId {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u32(self.0);
    }
}

/// A demand the flow planner cannot cover from inventory, asked of the router.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteQuery {
    /// Its id, the key of its answer.
    pub id: RouteQueryId,
    /// The holder that swaps.
    pub holder: HolderRef,
    /// What is asked.
    pub kind: RouteQueryKind,
    /// The intent whose demand it covers.
    pub demand: IntentIndex,
}

/// What a route query asks.
#[expect(
    clippy::exhaustive_enums,
    reason = "a query spends a bucket or covers a deficit (§5.4.5)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RouteQueryKind {
    /// Convert a policy bucket's inputs into its target asset: exact in.
    SpendBucket {
        /// The bucket.
        bucket: BucketId,
        /// Asset spent.
        asset_in: AssetId,
        /// Amount spent.
        amount_in: U256,
        /// Asset bought.
        asset_out: AssetId,
    },
    /// Buy exactly the missing amount of an asset: exact out.
    CoverDeficit {
        /// Funding asset.
        asset_in: AssetId,
        /// Asset bought.
        asset_out: AssetId,
        /// Amount bought.
        amount_out: U256,
    },
}

/// The router's answers, keyed by [`RouteQuery::id`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteAnswers {
    /// One answer per answered query.
    #[serde(with = "serde_pairs")]
    pub answers: BTreeMap<RouteQueryId, RouteAnswer>,
}

impl RouteAnswers {
    /// No answers: every query stays uncovered (the v1 planner, which never asks).
    #[must_use]
    pub const fn none() -> Self {
        Self {
            answers: BTreeMap::new(),
        }
    }

    /// The answer to `query`, if there is one.
    #[must_use]
    pub fn get(&self, query: RouteQueryId) -> Option<&RouteAnswer> {
        self.answers.get(&query)
    }
}

/// The router's answer to one query.
#[expect(clippy::exhaustive_enums, reason = "a query is routed or unroutable")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RouteAnswer {
    /// Routed through one venue.
    Routed {
        /// Venue name.
        venue: String,
        /// Legs in execution order.
        legs: Vec<SwapLegSpec>,
        /// Total amount in.
        amount_in: U256,
        /// Enforced total minimum out.
        min_out: U256,
    },
    /// No route within the mandate.
    Unroutable {
        /// Why.
        reason: String,
    },
}

/// Candidate pools of each venue, the seeds of the pool snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VenueSeeds {
    /// Pools by venue name.
    #[serde(deserialize_with = "serde_pairs::unique_object::deserialize")]
    pub pools: BTreeMap<String, Vec<Address>>,
}

/// Yield class and rate of each `(call, asset)` a round yields; an input of lowering (§5.8).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct YieldClassMap {
    /// By call index and yielded asset.
    #[serde(with = "serde_pairs")]
    pub by_call: BTreeMap<(u16, AssetId), (YieldClass, RateKind)>,
}

/// Everything the intent id is a pure function of (INV-DS-10, §5.4.4).
///
/// Equal inputs give an equal intent id. `now_unix` is the pinned block's timestamp, the plan's
/// only clock: a plan never reads the wall clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanInputs {
    /// `DesiredState::digest`.
    pub desired_digest: B256,
    /// Digest of the provider modules.
    pub providers_digest: B256,
    /// Canonical hash of the risk mandate.
    pub mandate_hash: B256,
    /// `ObservedState::digest`.
    pub observed_digest: B256,
    /// Hash of the pool snapshot, once routing ran.
    pub snapshot_hash: Option<B256>,
    /// Digest of the state records.
    pub records_digest: B256,
    /// Digest of the gas and fee inputs, simulated gas included.
    pub cost_model_digest: B256,
    /// Digest of the projected proceeds of a harvest preview (DD-32), if one ran.
    pub projected_digest: Option<B256>,
    /// The pinned block's timestamp.
    pub now_unix: u64,
}

impl PlanInputs {
    /// Canonical digest, `CanonicalWriter("hpm.dev/v2/plan-inputs")`, over every field in
    /// declaration order (an absent hash is `0`, a present one `1` and the hash). The plan
    /// artefact records it as `inputs_digest`.
    #[must_use]
    pub fn digest(&self) -> B256 {
        let mut w = CanonicalWriter::new("hpm.dev/v2/plan-inputs");
        w.write_b256(self.desired_digest)
            .write_b256(self.providers_digest)
            .write_b256(self.mandate_hash)
            .write_b256(self.observed_digest);
        self.snapshot_hash.write_canonical(&mut w);
        w.write_b256(self.records_digest)
            .write_b256(self.cost_model_digest);
        self.projected_digest.write_canonical(&mut w);
        w.write_u64(self.now_unix);
        w.finalize()
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{address, b256};

    use super::*;
    use crate::model::executable::tests::swap_leg;
    use crate::model::json::{refuses, round_trip};

    const HOLDER: Address = address!("0x1111111111111111111111111111111111111111");
    const POOL: Address = address!("0x00000000000000000000000000000000000000b2");

    fn usdc() -> AssetId {
        AssetId::erc20(Chain::Base, POOL)
    }

    fn inputs() -> PlanInputs {
        PlanInputs {
            desired_digest: B256::repeat_byte(0x01),
            providers_digest: B256::repeat_byte(0x02),
            mandate_hash: B256::repeat_byte(0x03),
            observed_digest: B256::repeat_byte(0x04),
            snapshot_hash: Some(B256::repeat_byte(0x05)),
            records_digest: B256::repeat_byte(0x06),
            cost_model_digest: B256::repeat_byte(0x07),
            projected_digest: None,
            now_unix: 1_794_000_000,
        }
    }

    fn queries() -> [RouteQuery; 2] {
        let holder = HolderRef {
            chain: Chain::Base,
            holder: HOLDER,
        };
        [
            RouteQuery {
                id: RouteQueryId(0),
                holder,
                kind: RouteQueryKind::SpendBucket {
                    bucket: BucketId(B256::repeat_byte(0x0b)),
                    asset_in: AssetId::native(Chain::Base),
                    amount_in: U256::from(100_u8),
                    asset_out: usdc(),
                },
                demand: IntentIndex(2),
            },
            RouteQuery {
                id: RouteQueryId(1),
                holder,
                kind: RouteQueryKind::CoverDeficit {
                    asset_in: usdc(),
                    asset_out: AssetId::native(Chain::Base),
                    amount_out: U256::from(7_u8),
                },
                demand: IntentIndex(0),
            },
        ]
    }

    fn answers() -> RouteAnswers {
        RouteAnswers {
            answers: BTreeMap::from([
                (
                    RouteQueryId(0),
                    RouteAnswer::Routed {
                        venue: "router".into(),
                        legs: vec![swap_leg()],
                        amount_in: U256::from(100_u8),
                        min_out: U256::from(99_u8),
                    },
                ),
                (
                    RouteQueryId(1),
                    RouteAnswer::Unroutable {
                        reason: "no eligible pool".into(),
                    },
                ),
            ]),
        }
    }

    /// Exhaustive: a new credit kind must be named here.
    const fn credit_tag(credit: Credit) -> u8 {
        match credit {
            Credit::Reserved => 0,
            Credit::EnforcedByBound => 1,
            Credit::GuardBatch => 2,
            Credit::Unenforced => 3,
        }
    }

    #[test]
    fn model_plan_seam_types_round_trip() {
        for query in queries() {
            assert_eq!(round_trip(&query), query);
        }
        let answers = answers();
        assert_eq!(round_trip(&answers), answers);
        assert_eq!(round_trip(&RouteAnswers::none()), RouteAnswers::none());
        let credits = [
            Credit::Reserved,
            Credit::EnforcedByBound,
            Credit::GuardBatch,
            Credit::Unenforced,
        ];
        assert_eq!(credits.map(credit_tag), [0, 1, 2, 3]);
        for credit in credits {
            assert_eq!(round_trip(&credit), credit);
        }
        let seeds = VenueSeeds {
            pools: BTreeMap::from([("router".to_owned(), vec![POOL, HOLDER])]),
        };
        assert_eq!(round_trip(&seeds), seeds);
        assert!(refuses::<VenueSeeds>(
            r#"{"pools":{"router":[],"router":[]}}"#
        ));
        assert!(!refuses::<VenueSeeds>(
            r#"{"pools":{"router":[],"wrapper":[]}}"#
        ));
        let classes = YieldClassMap {
            by_call: BTreeMap::from([
                ((0, usdc()), (YieldClass::Market, RateKind::Variable)),
                (
                    (1, AssetId::native(Chain::Base)),
                    (YieldClass::ProtocolRate, RateKind::Fixed),
                ),
            ]),
        };
        assert_eq!(round_trip(&classes), classes);
        assert_eq!(round_trip(&inputs()), inputs());
    }

    #[test]
    fn model_plan_answers_are_keyed_by_query_id() {
        let answers = answers();
        let [spend, cover] = queries();
        assert!(matches!(
            answers.get(spend.id),
            Some(RouteAnswer::Routed { .. })
        ));
        assert!(matches!(
            answers.get(cover.id),
            Some(RouteAnswer::Unroutable { .. })
        ));
        assert_eq!(RouteAnswers::none().get(spend.id), None);
        let text = serde_json::to_string(&answers).expect("serialises");
        assert!(text.starts_with(r#"{"answers":[[0,{"routed":"#), "{text}");
        let repeated = text.replacen(r#"[1,{"unroutable""#, r#"[0,{"unroutable""#, 1);
        assert_ne!(repeated, text);
        assert!(refuses::<RouteAnswers>(&repeated), "{repeated}");
    }

    #[test]
    fn model_plan_inputs_digest_golden() {
        let mut manual = CanonicalWriter::new("hpm.dev/v2/plan-inputs");
        manual
            .write_b256(B256::repeat_byte(0x01))
            .write_b256(B256::repeat_byte(0x02))
            .write_b256(B256::repeat_byte(0x03))
            .write_b256(B256::repeat_byte(0x04))
            .write_u8(1)
            .write_b256(B256::repeat_byte(0x05))
            .write_b256(B256::repeat_byte(0x06))
            .write_b256(B256::repeat_byte(0x07))
            .write_u8(0)
            .write_u64(1_794_000_000);
        assert_eq!(inputs().digest(), manual.finalize());
        assert_eq!(
            inputs().digest(),
            b256!("0x6c9642282846f198b32810a5336612b00ab77355a4a4d1724fdee437a5dcda7e")
        );
    }

    #[test]
    fn model_plan_inputs_digest_changes_with_every_input() {
        let base = inputs();
        let digest = base.digest();
        let byte = B256::repeat_byte(0xee);
        let changed = [
            PlanInputs {
                desired_digest: byte,
                ..base
            },
            PlanInputs {
                providers_digest: byte,
                ..base
            },
            PlanInputs {
                mandate_hash: byte,
                ..base
            },
            PlanInputs {
                observed_digest: byte,
                ..base
            },
            PlanInputs {
                snapshot_hash: None,
                ..base
            },
            PlanInputs {
                records_digest: byte,
                ..base
            },
            PlanInputs {
                cost_model_digest: byte,
                ..base
            },
            PlanInputs {
                projected_digest: Some(B256::ZERO),
                ..base
            },
            PlanInputs {
                now_unix: 1_794_000_001,
                ..base
            },
        ];
        for inputs in changed {
            assert_ne!(inputs.digest(), digest, "{inputs:?}");
        }
    }
}
