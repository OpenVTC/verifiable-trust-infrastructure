//! Evaluating vetting statements against a community's requirements.
//!
//! One counting rule, used by both sides:
//!
//! - the **applicant's client** feeds it what it can verify itself and shows
//!   the result as a checklist. It is advisory — "meets the published
//!   requirements", never "approved";
//! - the **community** feeds it what only it knows (current eligibility,
//!   revocation notices) and passes the result to its policy as facts. The
//!   policy decides; this only counts.
//!
//! Keeping the counting in one place means the checklist and the verdict cannot
//! drift apart on what "two distinct vetters" means.
//!
//! The requirements are the published [`VettingRequirements`] of
//! `vtc/join-requests/manifest/0.4`, and statements are counted in its
//! vocabulary.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::{VettingError, digest};
use crate::protocols::vetting::{
    VettingMethod, VettingRelationship, VettingRequirements, max_statement_age,
};

/// The member a criterion's `requirementsDigest` sits in, excluded from its own
/// digest.
pub const REQUIREMENTS_DIGEST_MEMBER: &str = "requirementsDigest";

/// The `vetting.ext` namespace a community publishes its hidden-vetting (PCS)
/// parameters under — suite, keys, live labels, the token drip, tick length,
/// events.
pub const HIDDEN_VETTING_EXT: &str = "org.openvtc.hidden-vetting";

/// The hidden-vetting parameters left out of the digest: how the community
/// *runs* its vetting, which it may change while applicants are gathering. The
/// suite and keys stay in — a proof is built under them, so an applicant must
/// never bind to keys it was not shown. Named rather than kept by allow-list,
/// so a parameter added later is covered until someone decides it need not be.
pub const HIDDEN_VETTING_OPERATIONAL: [&str; 5] = [
    "vetterLabels",
    "tokenLabels",
    "dripPerTick",
    "tickLength",
    "events",
];

/// `digestMultibase` over a manifest criterion without its own
/// `requirementsDigest`, nor the operational hidden-vetting parameters
/// ([`HIDDEN_VETTING_OPERATIONAL`] under `vetting.ext["org.openvtc.hidden-vetting"]`).
/// An applicant records it when it starts gathering; a changed digest means the
/// requirements changed.
///
/// The operational parameters say how this community runs its vetting — how
/// fast vetters draw tokens, which labels are live, its events — not what an
/// applicant must show. A hidden vetter's attestation is bound to this digest,
/// so with them inside it every such change (a new drip rate, a new live
/// period) silently voided every attestation in flight: the proof still
/// verified and none of it counted. Whether a token's label is still live is
/// checked on its own when a proof is read, so leaving them out gives nothing
/// away. The suite and keys remain covered.
///
/// Pass the criterion as received: a parsed criterion re-serialised drops any
/// member its generated type does not name, and so digests to something else.
///
/// # Errors
///
/// [`VettingError::Digest`] if the criterion cannot be canonicalised.
pub fn requirements_digest(criterion: &Value) -> Result<String, VettingError> {
    let mut criterion = criterion.clone();
    if let Some(map) = criterion.as_object_mut() {
        map.remove(REQUIREMENTS_DIGEST_MEMBER);
        if let Some(hidden) = map
            .get_mut("vetting")
            .and_then(|v| v.get_mut("ext"))
            .and_then(|e| e.get_mut(HIDDEN_VETTING_EXT))
            .and_then(Value::as_object_mut)
        {
            for member in HIDDEN_VETTING_OPERATIONAL {
                hidden.remove(member);
            }
        }
    }
    digest(&criterion)
}

/// One statement, reduced to what counting needs.
#[derive(Debug, Clone)]
pub struct StatementFacts {
    /// The statement `id`.
    pub statement_id: String,
    /// Who the vetter **is**, not which DID they used: the community passes its
    /// member id, a client passes the issuer DID. Two statements with the same
    /// value are one vetter (design D14).
    pub vetter: String,
    /// Method.
    pub method: VettingMethod,
    /// Claims the vetter verified.
    pub claims_verified: Vec<String>,
    /// Documentation the vetter relied on.
    pub document_classes: Vec<String>,
    /// Declared relationship.
    pub declared_relationship: VettingRelationship,
    /// Identity commitment.
    pub identity_commitment: String,
    /// `validFrom`.
    pub valid_from: std::time::SystemTime,
    /// The statement's community is the one evaluating.
    pub community_matches: bool,
    /// The vetter is eligible (held the role at issuance and still does, as
    /// far as the evaluator can tell).
    pub eligible: bool,
    /// A revocation notice exists.
    pub revoked: bool,
}

/// Why a statement did not count.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotCounted {
    /// The vetter is not an eligible vetter.
    NotEligible,
    /// The vetter withdrew it.
    Revoked,
    /// Issued for a different community.
    WrongCommunity,
    /// The method is not one the community accepts.
    MethodNotAccepted,
    /// The documentation is outside a floor the community set.
    DocumentationNotAccepted,
    /// A required claim was not verified.
    ClaimNotVerified(String),
    /// Older than `maxStatementAge`.
    TooOld,
    /// This vetter already has a statement that counts.
    SameVetter,
}

impl NotCounted {
    /// Stable code for facts and logs.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotEligible => "issuer-not-vetter",
            Self::Revoked => "revoked",
            Self::WrongCommunity => "wrong-community",
            Self::MethodNotAccepted => "method-not-accepted",
            Self::DocumentationNotAccepted => "documentation-not-accepted",
            Self::ClaimNotVerified(_) => "claim-not-verified",
            Self::TooOld => "too-old",
            Self::SameVetter => "same-vetter",
        }
    }
}

/// Something still missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Need {
    /// This many more statements from distinct eligible vetters.
    Statements(u32),
    /// This many more counted statements by `method`.
    Method(VettingMethod, u32),
}

impl Need {
    /// The `needs` string a verdict carries: `vetting:statements:<n>` or
    /// `vetting:method:<method>:<n>`. Verdict `needs` are strings on the wire,
    /// so this is their grammar.
    #[must_use]
    pub fn to_wire(self) -> String {
        match self {
            Self::Statements(n) => format!("vetting:statements:{n}"),
            Self::Method(method, n) => format!("vetting:method:{method}:{n}"),
        }
    }

    /// Parse a `needs` string. `None` for strings that are not vetting needs,
    /// which a client shows verbatim.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let rest = s.strip_prefix("vetting:")?;
        if let Some(n) = rest.strip_prefix("statements:") {
            return n.parse().ok().map(Self::Statements);
        }
        let (method, n) = rest.strip_prefix("method:")?.rsplit_once(':')?;
        Some(Self::Method(method.parse().ok()?, n.parse().ok()?))
    }
}

/// The outcome of counting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluation {
    /// Statement ids that count, one per vetter.
    pub counted: Vec<String>,
    /// Statement ids that do not, with every reason.
    pub not_counted: Vec<(String, Vec<NotCounted>)>,
    /// Counted statements by method.
    pub by_method: BTreeMap<VettingMethod, u32>,
    /// Counted statements by declared relationship.
    pub by_relationship: BTreeMap<VettingRelationship, u32>,
    /// All presented statements carry one identity commitment (or the
    /// requirements do not ask for consistency).
    pub commitments_consistent: bool,
    /// No relationship cap is exceeded.
    pub independence_ok: bool,
    /// What is still missing, methods in their declared order. Empty when the
    /// count and method floors are met.
    pub needs: Vec<Need>,
}

impl Evaluation {
    /// Distinct vetters counted.
    #[must_use]
    pub fn distinct_vetters(&self) -> usize {
        self.counted.len()
    }

    /// The count, method floors, commitment consistency and independence are
    /// all satisfied. For a community this is an input to policy, not the
    /// verdict.
    #[must_use]
    pub fn satisfied(&self) -> bool {
        self.needs.is_empty() && self.commitments_consistent && self.independence_ok
    }
}

fn saturating_u32(n: u64) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Count `statements` against `requirements` at `now`.
///
/// Statements from the same vetter count once; the most recent eligible one is
/// the one kept. Requirements are assumed to pass their
/// [`CheckShape`](crate::protocols::vetting::CheckShape); a `maxStatementAge`
/// too large to represent is read as the most restrictive interpretation, so
/// nothing counts as young enough.
#[must_use]
pub fn evaluate(
    requirements: &VettingRequirements,
    statements: &[StatementFacts],
    now: std::time::SystemTime,
) -> Evaluation {
    let max_age_declared = requirements.max_statement_age.is_some();
    let max_age = max_statement_age(requirements);
    let required_claims = requirements.required_claims.iter().flatten();
    let independence = requirements.independence.clone().unwrap_or_default();

    let mut ordered: Vec<&StatementFacts> = statements.iter().collect();
    ordered.sort_by_key(|s| std::cmp::Reverse(s.valid_from));

    let mut counted = Vec::new();
    let mut not_counted = Vec::new();
    let mut vetters = BTreeSet::new();
    let mut by_method: BTreeMap<VettingMethod, u32> = BTreeMap::new();
    let mut by_relationship: BTreeMap<VettingRelationship, u32> = BTreeMap::new();

    for s in ordered {
        let mut reasons = Vec::new();
        if !s.eligible {
            reasons.push(NotCounted::NotEligible);
        }
        if s.revoked {
            reasons.push(NotCounted::Revoked);
        }
        if !s.community_matches {
            reasons.push(NotCounted::WrongCommunity);
        }
        if !requirements.accepted_methods.contains(&s.method) {
            reasons.push(NotCounted::MethodNotAccepted);
        }
        if let Some(floor) = &requirements.accepted_document_classes {
            let documented = s
                .document_classes
                .iter()
                .any(|d| floor.iter().any(|f| f.as_str() == d.as_str()));
            let exempt =
                s.method == VettingMethod::PriorAcquaintance && s.document_classes.is_empty();
            if !documented && !exempt {
                reasons.push(NotCounted::DocumentationNotAccepted);
            }
        }
        for claim in required_claims.clone() {
            if !s
                .claims_verified
                .iter()
                .any(|c| c.as_str() == claim.as_str())
            {
                reasons.push(NotCounted::ClaimNotVerified(claim.to_string()));
            }
        }
        let too_old = match max_age {
            // A statement dated after `now` has no age yet.
            Some(age) => now
                .duration_since(s.valid_from)
                .is_ok_and(|held| held > age),
            None => max_age_declared,
        };
        if too_old {
            reasons.push(NotCounted::TooOld);
        }
        if reasons.is_empty() && vetters.contains(&s.vetter) {
            reasons.push(NotCounted::SameVetter);
        }

        if reasons.is_empty() {
            vetters.insert(s.vetter.clone());
            *by_method.entry(s.method).or_default() += 1;
            *by_relationship.entry(s.declared_relationship).or_default() += 1;
            counted.push(s.statement_id.clone());
        } else {
            not_counted.push((s.statement_id.clone(), reasons));
        }
    }

    let commitments_consistent = !independence
        .require_consistent_identity_commitment
        .unwrap_or(false)
        || statements
            .iter()
            .map(|s| s.identity_commitment.as_str())
            .collect::<BTreeSet<_>>()
            .len()
            <= 1;

    let independence_ok = independence
        .max_by_declared_relationship
        .iter()
        .flatten()
        .all(|(rel, max)| u64::from(by_relationship.get(rel).copied().unwrap_or(0)) <= *max);

    let mut needs = Vec::new();
    let have = u64::try_from(counted.len()).unwrap_or(u64::MAX);
    let wanted = requirements.min_statements.get();
    if have < wanted {
        needs.push(Need::Statements(saturating_u32(wanted - have)));
    }
    // The floors arrive as a map; report them in a stable order.
    let floors: BTreeMap<VettingMethod, u64> = requirements
        .min_by_method
        .iter()
        .flatten()
        .map(|(m, n)| (*m, *n))
        .collect();
    for (method, floor) in floors {
        let got = u64::from(by_method.get(&method).copied().unwrap_or(0));
        if got < floor {
            needs.push(Need::Method(method, saturating_u32(floor - got)));
        }
    }

    Evaluation {
        counted,
        not_counted,
        by_method,
        by_relationship,
        commitments_consistent,
        independence_ok,
        needs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::vetting::VETTED_PREDICATE;
    use serde_json::json;

    /// Republishing how hidden vetting runs — a new drip rate, a new live
    /// period — leaves the digest, and so every attestation made under it, as
    /// it was. New keys, or new requirements, still move it.
    #[test]
    fn operational_hidden_vetting_parameters_are_outside_the_digest() {
        let criterion = |key: &str, drip: u32, periods: &[&str], min: u32| {
            json!({
                "id": "vetted-member",
                "admission": "automatic",
                "vetting": {
                    "version": "0.1",
                    "minStatements": min,
                    "ext": { HIDDEN_VETTING_EXT: {
                        "suite": "pcs-1",
                        "tokenKey": key,
                        "vetterLabels": periods.iter().map(|p| format!("vetter/{p}")).collect::<Vec<_>>(),
                        "tokenLabels": ["token/2026-10"],
                        "dripPerTick": drip,
                        "tickLength": "P3D",
                        "events": [],
                    }},
                },
            })
        };
        let d = |c: Value| requirements_digest(&c).unwrap();
        let base = d(criterion("zKey", 100, &["2026-10"], 1));
        assert_eq!(
            base,
            d(criterion("zKey", 20, &["2026-10"], 1)),
            "a new drip rate"
        );
        assert_eq!(
            base,
            d(criterion("zKey", 100, &["2026-10b", "2026-10"], 1)),
            "a new live period"
        );
        assert_ne!(
            base,
            d(criterion("zOtherKey", 100, &["2026-10"], 1)),
            "new keys"
        );
        assert_ne!(
            base,
            d(criterion("zKey", 100, &["2026-10"], 2)),
            "new requirements"
        );
    }

    fn requirements() -> VettingRequirements {
        serde_json::from_value(json!({
            "version": "0.1",
            "statementType": VETTED_PREDICATE,
            "minStatements": 2,
            "minByMethod": { "inPerson": 1 },
            "acceptedMethods": ["inPerson", "video", "priorAcquaintance"],
            "requiredClaims": ["name.legal"],
            "maxStatementAge": "P120D",
            "eligibleVetters": { "role": "vetter" },
            "independence": {
                "maxByDeclaredRelationship": { "family": 0, "sameEmployer": 1 },
                "requireConsistentIdentityCommitment": true
            }
        }))
        .unwrap()
    }

    fn fact(id: &str, vetter: &str, method: VettingMethod, age_days: i64) -> StatementFacts {
        StatementFacts {
            statement_id: id.into(),
            vetter: vetter.into(),
            method,
            claims_verified: vec!["name.legal".into()],
            document_classes: vec!["passport".into()],
            declared_relationship: VettingRelationship::None,
            identity_commitment: "zSame".into(),
            valid_from: affinidi_time::now()
                - std::time::Duration::from_secs(86_400 * age_days.unsigned_abs()),
            community_matches: true,
            eligible: true,
            revoked: false,
        }
    }

    #[test]
    fn two_distinct_vetters_with_one_in_person_satisfy() {
        let e = evaluate(
            &requirements(),
            &[
                fact("s1", "carol", VettingMethod::Video, 10),
                fact("s2", "dave", VettingMethod::InPerson, 3),
            ],
            affinidi_time::now(),
        );
        assert_eq!(e.distinct_vetters(), 2);
        assert!(e.satisfied(), "{e:?}");
    }

    #[test]
    fn one_vetter_with_two_statements_counts_once() {
        let e = evaluate(
            &requirements(),
            &[
                fact("old", "carol", VettingMethod::InPerson, 30),
                fact("new", "carol", VettingMethod::InPerson, 1),
            ],
            affinidi_time::now(),
        );
        assert_eq!(
            e.counted,
            vec!["new".to_string()],
            "the most recent is kept"
        );
        assert_eq!(e.not_counted[0].1, vec![NotCounted::SameVetter]);
        assert_eq!(e.needs, vec![Need::Statements(1)]);
    }

    #[test]
    fn a_method_floor_is_a_need_of_its_own() {
        let e = evaluate(
            &requirements(),
            &[
                fact("s1", "carol", VettingMethod::Video, 1),
                fact("s2", "dave", VettingMethod::Video, 1),
            ],
            affinidi_time::now(),
        );
        assert_eq!(e.needs, vec![Need::Method(VettingMethod::InPerson, 1)]);
        assert_eq!(e.needs[0].to_wire(), "vetting:method:inPerson:1");
    }

    #[test]
    fn method_floors_are_reported_in_a_stable_order() {
        let mut req = requirements();
        req.accepted_methods = vec![
            VettingMethod::InPerson,
            VettingMethod::Video,
            VettingMethod::PriorAcquaintance,
        ];
        req.min_by_method = Some(
            [
                (VettingMethod::PriorAcquaintance, 1),
                (VettingMethod::Video, 1),
                (VettingMethod::InPerson, 1),
            ]
            .into_iter()
            .collect(),
        );
        for _ in 0..8 {
            let e = evaluate(&req, &[], affinidi_time::now());
            assert_eq!(
                e.needs,
                vec![
                    Need::Statements(2),
                    Need::Method(VettingMethod::InPerson, 1),
                    Need::Method(VettingMethod::Video, 1),
                    Need::Method(VettingMethod::PriorAcquaintance, 1),
                ]
            );
        }
    }

    #[test]
    fn ineligible_revoked_stale_and_foreign_statements_do_not_count() {
        let mut ineligible = fact("s1", "a", VettingMethod::InPerson, 1);
        ineligible.eligible = false;
        let mut revoked = fact("s2", "b", VettingMethod::InPerson, 1);
        revoked.revoked = true;
        let stale = fact("s3", "c", VettingMethod::InPerson, 200);
        let mut foreign = fact("s4", "d", VettingMethod::InPerson, 1);
        foreign.community_matches = false;
        let mut unverified = fact("s5", "e", VettingMethod::InPerson, 1);
        unverified.claims_verified.clear();

        let e = evaluate(
            &requirements(),
            &[ineligible, revoked, stale, foreign, unverified],
            affinidi_time::now(),
        );
        assert!(e.counted.is_empty());
        let codes: BTreeSet<&str> = e
            .not_counted
            .iter()
            .flat_map(|(_, r)| r.iter().map(NotCounted::code))
            .collect();
        for code in [
            "issuer-not-vetter",
            "revoked",
            "too-old",
            "wrong-community",
            "claim-not-verified",
        ] {
            assert!(codes.contains(code), "missing {code} in {codes:?}");
        }
    }

    #[test]
    fn relationship_caps_are_independence_not_count() {
        let mut family = fact("s2", "dave", VettingMethod::InPerson, 1);
        family.declared_relationship = VettingRelationship::Family;
        let e = evaluate(
            &requirements(),
            &[fact("s1", "carol", VettingMethod::Video, 1), family],
            affinidi_time::now(),
        );
        assert!(e.needs.is_empty());
        assert!(!e.independence_ok);
        assert!(!e.satisfied());
    }

    #[test]
    fn different_commitments_mean_different_identities() {
        let mut other = fact("s2", "dave", VettingMethod::InPerson, 1);
        other.identity_commitment = "zDifferent".into();
        let e = evaluate(
            &requirements(),
            &[fact("s1", "carol", VettingMethod::Video, 1), other],
            affinidi_time::now(),
        );
        assert!(!e.commitments_consistent);
        assert!(!e.satisfied());
    }

    #[test]
    fn documentation_is_unconstrained_unless_the_community_sets_a_floor() {
        let mut known = fact("s1", "carol", VettingMethod::PriorAcquaintance, 1);
        known.document_classes.clear();
        let mut odd = fact("s2", "dave", VettingMethod::InPerson, 1);
        odd.document_classes = vec!["libraryCard".into()];

        let e = evaluate(
            &requirements(),
            &[known.clone(), odd.clone()],
            affinidi_time::now(),
        );
        assert!(e.satisfied(), "each vetter decides (D16): {e:?}");

        let mut floored = requirements();
        floored.accepted_document_classes = Some(vec!["passport".try_into().unwrap()]);
        let e = evaluate(&floored, &[known, odd], affinidi_time::now());
        assert_eq!(
            e.counted,
            vec!["s1".to_string()],
            "prior acquaintance is exempt"
        );
    }

    #[test]
    fn an_age_limit_too_large_to_represent_counts_nothing() {
        let mut req = requirements();
        req.max_statement_age = Some("P9999999999999999999W".try_into().unwrap());
        let e = evaluate(
            &req,
            &[fact("s1", "carol", VettingMethod::InPerson, 0)],
            affinidi_time::now(),
        );
        assert!(e.counted.is_empty());
    }

    #[test]
    fn needs_round_trip_through_their_wire_strings() {
        for need in [
            Need::Statements(3),
            Need::Method(VettingMethod::PriorAcquaintance, 1),
        ] {
            assert_eq!(Need::parse(&need.to_wire()), Some(need));
        }
        assert_eq!(Need::parse("vc:Endorsement"), None);
        assert_eq!(Need::parse("vetting:method:telepathy:1"), None);
    }

    #[test]
    fn the_digest_ignores_itself_and_tracks_everything_else() {
        let criterion = json!({ "id": "kernel", "vetting": { "minStatements": 2 } });
        let d = requirements_digest(&criterion).unwrap();
        let mut with_digest = criterion.clone();
        with_digest[REQUIREMENTS_DIGEST_MEMBER] = json!(d);
        assert_eq!(requirements_digest(&with_digest).unwrap(), d);

        let mut changed = criterion;
        changed["vetting"]["minStatements"] = json!(3);
        assert_ne!(requirements_digest(&changed).unwrap(), d);
    }
}
