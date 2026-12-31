//! What an administrator is told in the log about a stored join criterion: that
//! it asks for a predicate the community has not registered, which counts in a
//! credential of no type; that it asks for a statement and leaves its predicate
//! open; and that it takes a pseudonym proof over any issuer's credential.
//! Storing the criterion stays allowed.

use serde_json::Value;
use tracing::warn;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

#[cfg(feature = "bbs")]
use super::accepts::CredentialIssuers;
use super::accepts::{AcceptsCriterion, list_accepts};
use crate::credentials::statement_rule::StatementRule;

/// Warn about every stored criterion, as [`warn_about_criterion`] does.
pub(crate) async fn warn_about_criteria(
    schemas_ks: &KeyspaceHandle,
    endorsement_types_ks: &KeyspaceHandle,
) -> Result<(), AppError> {
    let rule = StatementRule::read(schemas_ks, endorsement_types_ks).await?;
    for criterion in list_accepts(schemas_ks).await? {
        warn_about_criterion(&criterion, &rule);
    }
    Ok(())
}

/// Warn when `criterion` asks for predicates that `rule` does not accept, when
/// it asks for a statement without naming its predicate, and when it takes a pseudonym proof over a credential of any issuer.
pub(crate) fn warn_about_criterion(criterion: &AcceptsCriterion, rule: &StatementRule) {
    #[cfg(feature = "bbs")]
    if criterion.query.is_some() && criterion.credential_issuers == Some(CredentialIssuers::Any) {
        warn!(
            criterion = %criterion.id,
            "a join criterion takes credentials of any issuer: a bbs-2023 pseudonym proof shows \
             that the presenter holds the credential's secret, not that they control the DID it \
             names. Set credentialIssuers to community or recognised if that matters here"
        );
    }
    let missing = unregistered_predicates(criterion, rule);
    if !missing.is_empty() {
        warn!(
            criterion = %criterion.id,
            predicates = ?missing,
            "a join criterion asks for a predicate this community has not registered. A \
             credential of any type that shows it does not count: register the predicate with \
             vtc/endorsement-types/register, or change the criterion"
        );
    }
    let open = queries_open_to_any_predicate(criterion, rule);
    if !open.is_empty() {
        warn!(
            criterion = %criterion.id,
            queries = ?open,
            "a join criterion asks for a statement without naming the values its `predicate` may \
             have: one under any predicate this community has registered meets it, now or later. \
             Name the values in the criterion's query"
        );
    }
}

/// The credential queries that ask for a statement, by its type or by its
/// `predicate`, and that can be met without one of the predicates they name.
fn queries_open_to_any_predicate(
    criterion: &AcceptsCriterion,
    rule: &StatementRule,
) -> Vec<String> {
    let Ok(Some(query)) = criterion.dcql() else {
        return Vec::new();
    };
    let mut open = Vec::new();
    for cq in &query.credentials {
        let claims: Vec<Value> = cq
            .claims
            .iter()
            .flatten()
            .filter_map(|c| serde_json::to_value(c).ok())
            .collect();
        let on_predicate = |c: &&Value| c["path"].as_array().is_some_and(|p| names_predicate(p));
        let naming: Vec<&Value> = claims
            .iter()
            .filter(on_predicate)
            .filter(|c| c["values"].is_array())
            .collect();
        let named = match &cq.claim_sets {
            None => !naming.is_empty(),
            Some(sets) => sets
                .iter()
                .all(|set| set.iter().any(|id| naming.iter().any(|c| c["id"] == **id))),
        };
        let asks = claims.iter().any(|c| on_predicate(&c))
            || ["vct_values", "type_values"].iter().any(|selector| {
                cq.meta
                    .as_ref()
                    .and_then(|m| m.get(*selector))
                    .is_some_and(|v| names_a_statement(rule, v))
            });
        if asks && !named {
            open.push(cq.id.clone());
        }
    }
    open
}

/// Whether a type selector, however nested, names a statement.
fn names_a_statement(rule: &StatementRule, selector: &Value) -> bool {
    match selector {
        Value::String(t) => rule.names_statement(t),
        Value::Array(a) => a.iter().any(|v| names_a_statement(rule, v)),
        _ => false,
    }
}

fn unregistered_predicates(criterion: &AcceptsCriterion, rule: &StatementRule) -> Vec<String> {
    let mut missing = asked_predicates(criterion);
    missing.retain(|p| !rule.accepts(p));
    missing
}

/// The predicates a criterion names: the values its query gives for a
/// credential's `predicate`, whatever its type, and the statement type its vetting counts.
fn asked_predicates(criterion: &AcceptsCriterion) -> Vec<String> {
    let mut asked: Vec<String> = Vec::new();
    // A stored query that no longer parses fails where it is used.
    if let Ok(Some(query)) = criterion.dcql() {
        for cq in &query.credentials {
            for claim in cq.claims.iter().flatten() {
                let Ok(claim) = serde_json::to_value(claim) else {
                    continue;
                };
                if claim["path"].as_array().is_some_and(|p| names_predicate(p))
                    && let Some(values) = claim["values"].as_array()
                {
                    asked.extend(values.iter().filter_map(Value::as_str).map(String::from));
                }
            }
        }
    }
    if let Some(vetting) = &criterion.vetting {
        asked.push(vetting.statement_type.to_string());
    }
    asked.sort();
    asked.dedup();
    asked
}

/// `predicate`, or the same in the subject or one of the subjects under
/// `credentialSubject`, there or under `vc`: where a presented credential's
/// predicate is read from.
fn names_predicate(path: &[Value]) -> bool {
    let path = match path {
        [vc, rest @ ..] if vc == "vc" => rest,
        whole => whole,
    };
    match path {
        [p] => p == "predicate",
        [s, p] => s == "credentialSubject" && p == "predicate",
        [s, n, p] => s == "credentialSubject" && !n.is_string() && p == "predicate",
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::super::accepts::Admission;
    use super::*;
    use serde_json::json;

    const OWN: &str = "https://community.example/predicates/resident/1";
    const OTHER: &str = "https://community.example/predicates/neighbour/1";

    fn asking(credential: Value) -> AcceptsCriterion {
        let mut c = AcceptsCriterion::new("residents", Admission::Automatic, "did:key:zAdmin");
        c.query = Some(json!({ "credentials": [credential] }));
        c
    }

    #[test]
    fn a_criterion_is_named_with_the_predicates_it_asks_for_and_lacks() {
        const STATEMENT: &str = "StatementCredential";
        const ALIAS: &str = "https://community.example/types/attestation";
        let rule = StatementRule::of(&[dtg_credentials::ENDORSES_V1], &[ALIAS]);
        let sd_jwt = |types: Value, path: Value, values: Value| {
            asking(json!({
                "id": "s", "format": "dc+sd-jwt", "meta": { "vct_values": types },
                "claims": [{ "path": path, "values": values }]
            }))
        };
        for (criterion, missing) in [
            (
                sd_jwt(json!([STATEMENT]), json!(["predicate"]), json!([OWN])),
                vec![OWN],
            ),
            (
                sd_jwt(
                    json!([STATEMENT]),
                    json!(["predicate"]),
                    json!([OWN, dtg_credentials::ENDORSES_V1, OTHER]),
                ),
                vec![OTHER, OWN],
            ),
            (
                sd_jwt(
                    json!([STATEMENT]),
                    json!(["predicate"]),
                    json!([dtg_credentials::ENDORSES_V1]),
                ),
                vec![],
            ),
            (
                sd_jwt(json!([ALIAS]), json!(["predicate"]), json!([OWN])),
                vec![OWN],
            ),
            // Another type's claim of that name, and another claim.
            (
                sd_jwt(json!(["Permit"]), json!(["predicate"]), json!([OWN])),
                vec![OWN],
            ),
            (
                sd_jwt(json!([STATEMENT]), json!(["given_name"]), json!(["Alice"])),
                vec![],
            ),
            (
                asking(json!({
                    "id": "s", "format": "ldp_vc", "meta": { "type_values": [[STATEMENT]] },
                    "claims": [{ "path": ["credentialSubject", "predicate"], "values": [OWN] }]
                })),
                vec![OWN],
            ),
        ] {
            assert_eq!(
                unregistered_predicates(&criterion, &rule),
                missing,
                "{:?}",
                criterion.query
            );
        }
    }

    #[test]
    fn a_criterion_that_leaves_the_predicate_open_is_named() {
        let alias = "https://community.example/types/attestation";
        let rule = StatementRule::of(&[OWN], &[alias]);
        let path = json!(["credentialSubject", "predicate"]);
        let of = |types: Value, claims: Value, sets: Value| {
            let mut q = json!({
                "id": "s", "format": "ldp_vc", "meta": { "type_values": [types] },
                "claims": claims, "claim_sets": sets
            });
            q.as_object_mut().unwrap().retain(|_, v| !v.is_null());
            asking(q)
        };
        let named = json!({ "id": "p", "path": path, "values": [OWN] });
        let open = json!({ "id": "p", "path": path });
        let name = json!({ "id": "n", "path": ["credentialSubject", "name"] });
        let statement = json!(["StatementCredential"]);
        for (criterion, warned) in [
            (of(statement.clone(), json!(null), json!(null)), true),
            (of(json!([alias]), json!(null), json!(null)), true),
            (of(statement.clone(), json!([name]), json!(null)), true),
            (of(statement.clone(), json!([open]), json!(null)), true),
            (of(statement.clone(), json!([named]), json!(null)), false),
            // An alternative that leaves the named claim out.
            (
                of(
                    statement.clone(),
                    json!([named, name]),
                    json!([["p"], ["n"]]),
                ),
                true,
            ),
            (
                of(statement, json!([named, name]), json!([["p", "n"], ["p"]])),
                false,
            ),
            (of(json!(["Permit"]), json!([open]), json!(null)), true),
            (of(json!(["Permit"]), json!([name]), json!(null)), false),
        ] {
            let logs = crate::test_support::CapturedWarnings::start();
            warn_about_criterion(&criterion, &rule);
            assert_eq!(
                logs.text().contains("without naming"),
                warned,
                "{:?}",
                criterion.query
            );
        }
    }

    #[cfg(feature = "bbs")]
    #[test]
    fn a_query_open_to_any_issuer_is_named() {
        let rule = StatementRule::of(&[], &[]);
        let mut c = asking(json!({ "id": "s", "format": "ldp_vc" }));
        for (issuers, query, named) in [
            (CredentialIssuers::Any, c.query.clone(), true),
            (CredentialIssuers::Any, None, false),
            (CredentialIssuers::Recognised, c.query.clone(), false),
            (CredentialIssuers::Community, c.query.clone(), false),
        ] {
            c.credential_issuers = Some(issuers);
            c.query = query;
            let logs = crate::test_support::CapturedWarnings::start();
            warn_about_criterion(&c, &rule);
            assert_eq!(logs.text().contains("pseudonym proof"), named, "{c:?}");
        }
    }
}
