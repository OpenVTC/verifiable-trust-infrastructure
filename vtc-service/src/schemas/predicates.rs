//! Join criteria that ask for a statement under a predicate the community has
//! not registered. Such a statement counts on no path, so the criterion cannot be
//! met by one until the predicate is registered. Storing the criterion stays
//! allowed; the administrator is told in the log.

use serde_json::Value;
use tracing::warn;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use super::accepts::{AcceptsCriterion, list_accepts};
use crate::credentials::statement_rule::StatementRule;

/// Warn about every stored criterion that asks for an unregistered predicate.
/// Returns each one's id and those predicates.
pub(crate) async fn warn_unregistered_predicates(
    schemas_ks: &KeyspaceHandle,
    endorsement_types_ks: &KeyspaceHandle,
) -> Result<Vec<(String, Vec<String>)>, AppError> {
    let rule = StatementRule::read(schemas_ks, endorsement_types_ks).await?;
    Ok(list_accepts(schemas_ks)
        .await?
        .iter()
        .filter_map(|c| {
            let missing = warn_unregistered_predicates_of(c, &rule);
            (!missing.is_empty()).then(|| (c.id.clone(), missing))
        })
        .collect())
}

/// Warn when `criterion` asks for predicates that `rule` does not accept,
/// and return them.
pub(crate) fn warn_unregistered_predicates_of(
    criterion: &AcceptsCriterion,
    rule: &StatementRule,
) -> Vec<String> {
    let mut missing = asked_predicates(criterion, rule);
    missing.retain(|p| !rule.accepts(p));
    if !missing.is_empty() {
        warn!(
            criterion = %criterion.id,
            predicates = ?missing,
            "a join criterion asks for a statement under a predicate this community has not \
             registered, so such a statement does not count: register the predicate with \
             vtc/endorsement-types/register, or change the criterion"
        );
    }
    missing
}

/// The predicates a criterion names: the values its query gives for a
/// statement's `predicate`, and the statement type its vetting counts.
fn asked_predicates(criterion: &AcceptsCriterion, rule: &StatementRule) -> Vec<String> {
    let mut asked: Vec<String> = Vec::new();
    // A stored query that no longer parses fails where it is used.
    if let Ok(Some(query)) = criterion.dcql() {
        for cq in &query.credentials {
            let types = |selector: &str| cq.meta.as_ref().and_then(|m| m.get(selector));
            if !may_be_statement(rule, types("vct_values"), types("type_values")) {
                continue;
            }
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

/// Whether a credential query's type selectors admit a statement: they name that
/// type, or no type at all.
fn may_be_statement(
    rule: &StatementRule,
    vct_values: Option<&Value>,
    type_values: Option<&Value>,
) -> bool {
    fn names(rule: &StatementRule, v: &Value) -> bool {
        match v {
            Value::String(t) => rule.names_statement(t),
            Value::Array(a) => a.iter().any(|v| names(rule, v)),
            _ => false,
        }
    }
    let mut selectors = [vct_values, type_values].into_iter().flatten().peekable();
    selectors.peek().is_none() || selectors.any(|v| names(rule, v))
}

/// `predicate`, or the same in the subject or one of the subjects under
/// `credentialSubject`, there or under `vc`: where a presented statement's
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
                vec![],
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
                warn_unregistered_predicates_of(&criterion, &rule),
                missing,
                "{:?}",
                criterion.query
            );
        }
    }
}
