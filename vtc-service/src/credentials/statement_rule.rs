//! The one rule for a predicate presented to this community: on
//! `credential-exchange/present`, embedded in a join request, in a wallet's
//! answer and the evidence recorded from one, and in a personhood assertion. A credential of any type that shows a `predicate` shows
//! one the community has registered (`vtc/endorsement-types/register/0.1`), and
//! a statement shows one.

use std::fmt;

use dtg_credentials::PredicateAcceptList;
use serde_json::Value as JsonValue;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use crate::credentials::ingress::{
    shows_an_unreadable_predicate, stated_predicates, states_a_predicate,
};
use crate::server::AppState;

const STATEMENT: &str = vta_sdk::protocols::members::STATEMENT_CREDENTIAL_TYPE;

/// Why a presented credential does not count here.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StatementRefusal<'a> {
    /// A statement that shows no predicate, so what it states is unknown. A
    /// selectively disclosable one its holder left out reads the same.
    NoPredicate,
    /// It shows a predicate that is not an identifier.
    Unreadable,
    /// It states a predicate the community has not registered.
    Unregistered(&'a str),
}

impl fmt::Display for StatementRefusal<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPredicate => f.write_str("shows no `predicate`"),
            Self::Unreadable => f.write_str("shows a `predicate` that is not an identifier"),
            Self::Unregistered(predicate) => write!(
                f,
                "is under predicate `{predicate}`, which this community does not accept in a \
                 credential of any type — an administrator can register it with \
                 vtc/endorsement-types/register"
            ),
        }
    }
}

/// The predicates the community accepts, read once per presentation.
pub(crate) struct StatementRule {
    accepted: PredicateAcceptList,
    /// The registered type URIs a `StatementCredential` is also known by.
    also_known_as: Vec<String>,
}

impl StatementRule {
    pub(crate) async fn load(state: &AppState) -> Result<Self, AppError> {
        Self::read(&state.schemas_ks, &state.endorsement_types_ks).await
    }

    pub(crate) async fn read(
        schemas_ks: &KeyspaceHandle,
        endorsement_types_ks: &KeyspaceHandle,
    ) -> Result<Self, AppError> {
        Ok(Self {
            accepted: crate::endorsement_types::accept_list(endorsement_types_ks).await?,
            also_known_as: crate::schemas::list_schemas(schemas_ks)
                .await?
                .into_iter()
                .filter(|entry| entry.dtg_type.as_deref() == Some(STATEMENT))
                .map(|entry| entry.type_uri)
                .collect(),
        })
    }

    /// Why a credential does not count, or `None`. `vct` is its type and `types`
    /// every type it carries, as far as the caller has them.
    ///
    /// A shown predicate is held to the list whatever the type. One that is not
    /// shown is missed only in a statement.
    pub(crate) fn refusal<'a>(
        &self,
        vct: Option<&str>,
        types: &[String],
        claims: &'a JsonValue,
    ) -> Option<StatementRefusal<'a>> {
        let is_statement = vct
            .into_iter()
            .chain(types.iter().map(String::as_str))
            .any(|t| self.names_statement(t));
        if is_statement && !states_a_predicate(claims) {
            return Some(StatementRefusal::NoPredicate);
        }
        if shows_an_unreadable_predicate(claims) {
            return Some(StatementRefusal::Unreadable);
        }
        stated_predicates(claims)
            .into_iter()
            .find(|p| !self.accepts(p))
            .map(StatementRefusal::Unregistered)
    }

    /// [`Self::refusal`] of a W3C credential, read as the document it is.
    pub(crate) fn document_refusal<'a>(&self, vc: &'a JsonValue) -> Option<StatementRefusal<'a>> {
        let types: Vec<String> = match vc.get("type") {
            Some(JsonValue::Array(types)) => types
                .iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_string)
                .collect(),
            Some(JsonValue::String(one)) => vec![one.clone()],
            _ => Vec::new(),
        };
        self.refusal(None, &types, vc)
    }

    pub(crate) fn accepts(&self, predicate: &str) -> bool {
        self.accepted.contains(predicate)
    }

    /// `StatementCredential`, an IRI ending in it, or a registered URI for it.
    pub(crate) fn names_statement(&self, type_name: &str) -> bool {
        type_name.rsplit(['#', '/', ':']).next() == Some(STATEMENT)
            || self.also_known_as.iter().any(|t| t == type_name)
    }
}

#[cfg(test)]
impl StatementRule {
    pub(crate) fn of(accepted: &[&str], also_known_as: &[&str]) -> Self {
        Self {
            accepted: PredicateAcceptList::from_iris(accepted.iter().map(|p| p.to_string()))
                .unwrap(),
            also_known_as: also_known_as.iter().map(|t| t.to_string()).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const OWN: &str = "https://community.example/predicates/resident/1";
    const ALIAS: &str = "https://community.example/types/attestation";

    fn rule() -> StatementRule {
        StatementRule::of(&[dtg_credentials::ENDORSES_V1], &[ALIAS])
    }

    #[test]
    fn a_statement_is_known_by_any_type_that_names_it() {
        let iri = "https://example.org/t#StatementCredential";
        let types = |t: &[&str]| t.iter().map(|t| t.to_string()).collect::<Vec<_>>();
        for (vct, types, statement) in [
            (Some(STATEMENT), types(&[]), true),
            (Some(iri), types(&[]), true),
            (Some(ALIAS), types(&[]), true),
            (Some("Permit"), types(&["Permit", STATEMENT]), true),
            (None, types(&["VerifiableCredential"]), false),
            (None, types(&[]), false),
            (Some("Permit"), types(&["Permit"]), false),
            (Some("NotAStatementCredential"), types(&[]), false),
        ] {
            assert_eq!(
                rule().refusal(vct, &types, &json!({ "a": 1 })),
                statement.then_some(StatementRefusal::NoPredicate),
                "{vct:?} {types:?}"
            );
            // What is shown is held to the list whatever the type.
            assert_eq!(
                rule().refusal(vct, &types, &json!({ "predicate": OWN })),
                Some(StatementRefusal::Unregistered(OWN)),
                "{vct:?} {types:?}"
            );
        }
    }

    #[test]
    fn a_predicate_shown_in_another_type_is_an_accepted_identifier() {
        let endorses = dtg_credentials::ENDORSES_V1;
        for (shown, expected) in [
            (json!(endorses), None),
            (json!([endorses]), None),
            (
                json!([endorses, OWN]),
                Some(StatementRefusal::Unregistered(OWN)),
            ),
            (json!([endorses, 1]), Some(StatementRefusal::Unreadable)),
            (json!([]), Some(StatementRefusal::Unreadable)),
            (json!({ "op": "gte" }), Some(StatementRefusal::Unreadable)),
            (json!(null), Some(StatementRefusal::Unreadable)),
        ] {
            for claims in [
                json!({ "predicate": shown }),
                json!({ "credentialSubject": { "predicate": shown } }),
            ] {
                let refusal = rule().refusal(Some("Permit"), &[], &claims);
                assert_eq!(refusal, expected, "{claims}");
            }
        }
    }

    #[test]
    fn a_statement_shows_a_registered_predicate_wherever_it_can_be_read() {
        let endorses = dtg_credentials::ENDORSES_V1;
        let unregistered = Some(StatementRefusal::Unregistered(OWN));
        for (claims, expected) in [
            (json!({ "predicate": endorses }), None),
            (
                json!({ "credentialSubject": { "predicate": endorses } }),
                None,
            ),
            (
                json!({ "vc": { "credentialSubject": { "predicate": endorses } } }),
                None,
            ),
            (json!({}), Some(StatementRefusal::NoPredicate)),
            (
                json!({ "predicate": [endorses] }),
                Some(StatementRefusal::NoPredicate),
            ),
            (
                json!({ "predicate": endorses, "credentialSubject": [{ "predicate": [OWN] }] }),
                unregistered,
            ),
            (
                json!({ "vc": { "credentialSubject": { "predicate": OWN } } }),
                Some(StatementRefusal::Unregistered(OWN)),
            ),
        ] {
            assert_eq!(
                rule().refusal(Some(STATEMENT), &[], &claims),
                expected,
                "{claims}"
            );
        }
    }
}
